// Package teststore starts an S3-compatible object store for the stand-in
// tests (make standin-test): the pinned stand-in, or, with
// SUPAPACE_STANDIN_S3=second, the pinned second implementation. Both are
// pinned in internal/nodecfg/images.lock; the tests start them by digest.
// The store serves TLS on a loopback port with a certificate for the name
// given, made here, and holds the identities asked for. Tests only.
package teststore

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Amphoze/supapace/internal/dockerx"
)

// The two implementations, by digest, as images.lock pins them.
const (
	StandinImage = "chrislusf/seaweedfs@sha256:4b42c212543a0acd4c0e675215ecdcaf62a186ef98def76c7e12701871222d15"
	SecondImage  = "pgsty/minio@sha256:b6bfe7239bfc83fb90d31612d9704d86039dd714f7904b3f1ad68f211e602372"
)

// Impl is the implementation the stand-in tests run against: "standin"
// unless SUPAPACE_STANDIN_S3=second.
func Impl() string {
	if os.Getenv("SUPAPACE_STANDIN_S3") == "second" {
		return "second"
	}
	return "standin"
}

// Identity is one credential. Admin may do anything; the others may, on the
// buckets named, read objects and bucket settings (Read), list keys, versions
// and uploads (List), and write and complete uploads (Write). The stand-in's
// write right includes deletes (it has no finer one); the second
// implementation's does not.
type Identity struct {
	Name              string
	Admin             bool
	Read, List, Write []string
}

// Store is one started store.
type Store struct {
	Impl, Container, CA string
	Addr                netip.AddrPort
	Keys                map[string][2]string // identity → access key, secret key
}

// Start starts Impl() as container "<prefix>-<random>" with a memory limit of
// 1 GiB and its data on a tmpfs of 512 MiB. A watchdog removes the container
// once this process is gone. The store is not necessarily ready: the caller
// waits for a signed request to be answered. Every identity's keys are random.
func Start(prefix, serverName string, ids []Identity) (*Store, error) {
	s := &Store{Impl: Impl(), Keys: map[string][2]string{}}
	dir, err := os.MkdirTemp("", prefix+"-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if s.CA, err = writeTLS(dir, serverName, s.Impl); err != nil {
		return nil, err
	}
	for _, id := range ids {
		s.Keys[id.Name] = [2]string{rnd(10), rnd(20)}
	}
	ctx := context.Background()
	name := prefix + "-" + rnd(4)
	w := exec.Command("sh", "-c", `while kill -0 "$1" 2>/dev/null; do sleep 1; done
		docker unpause "$2" >/dev/null 2>&1; docker rm -f -v "$2" >/dev/null 2>&1; sleep 5; docker rm -f -v "$2" >/dev/null 2>&1`,
		"sh", strconv.Itoa(os.Getpid()), name)
	w.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := w.Start(); err != nil {
		return nil, err
	}
	w.Process.Release()
	args := []string{"create", "--label", "supapace.test=1", "--name", name, "-p", "127.0.0.1:0:9443", "--memory", "1g",
		"--tmpfs", "/data:size=512m"}
	var root [2]string
	if s.Impl == "standin" {
		if err := os.WriteFile(filepath.Join(dir, "s3.json"), seaweedIdentities(ids, s.Keys), 0o644); err != nil {
			return nil, err
		}
		args = append(args, "--entrypoint", "weed", StandinImage, "mini", "-dir=/data", "-ip=127.0.0.1", "-ip.bind=0.0.0.0",
			"-s3.port.https=9443", "-s3.cert.file=/tls/cert.pem", "-s3.key.file=/tls/key.pem", "-s3.config=/tls/s3.json")
	} else {
		root = [2]string{rnd(10), rnd(20)}
		for _, id := range ids {
			if id.Admin {
				s.Keys[id.Name] = root
			} else if err := os.WriteFile(filepath.Join(dir, id.Name+".policy.json"), minioPolicy(id), 0o644); err != nil {
				return nil, err
			}
		}
		args = append(args, "-e", "MINIO_ROOT_USER="+root[0], "-e", "MINIO_ROOT_PASSWORD="+root[1], "-e", "MINIO_BROWSER=off",
			"--entrypoint", "minio", SecondImage, "server", "/data", "--address", ":9443", "--certs-dir", "/tls", "--quiet")
	}
	if _, err := dockerx.Run(ctx, args...); err != nil {
		return nil, err
	}
	s.Container = name
	if _, err := dockerx.Run(ctx, "cp", dir+"/.", name+":/tls"); err != nil {
		return s, err
	}
	if _, err := dockerx.Run(ctx, "start", name); err != nil {
		return s, err
	}
	out, err := dockerx.Run(ctx, "port", name, "9443/tcp")
	if err != nil {
		return s, err
	}
	if s.Addr, err = netip.ParseAddrPort(strings.TrimSpace(strings.Split(out, "\n")[0])); err != nil {
		return s, fmt.Errorf("docker port: %q", out)
	}
	if s.Impl == "second" {
		return s, s.minioIdentities(ctx, ids, root)
	}
	return s, nil
}

// Close removes the container.
func (s *Store) Close() {
	if s != nil && s.Container != "" {
		dockerx.Run(context.Background(), "rm", "-f", "-v", s.Container)
	}
}

func rnd(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }

func seaweedIdentities(ids []Identity, keys map[string][2]string) []byte {
	type cred struct {
		AccessKey string `json:"accessKey"`
		SecretKey string `json:"secretKey"`
	}
	type ident struct {
		Name        string   `json:"name"`
		Credentials []cred   `json:"credentials"`
		Actions     []string `json:"actions"`
	}
	var out struct {
		Identities []ident `json:"identities"`
	}
	for _, id := range ids {
		acts := []string{}
		if id.Admin {
			acts = []string{"Admin", "Read", "List", "Tagging", "Write"}
		}
		for right, buckets := range map[string][]string{"Read": id.Read, "List": id.List, "Write": id.Write} {
			for _, b := range buckets {
				acts = append(acts, right+":"+b)
			}
		}
		k := keys[id.Name]
		out.Identities = append(out.Identities, ident{id.Name, []cred{{k[0], k[1]}}, acts})
	}
	b, _ := json.Marshal(out)
	return b
}

// minioPolicy is the identity's rights as a policy: no delete of an object
// or a version.
func minioPolicy(id Identity) []byte {
	type stmt struct {
		Effect   string
		Action   []string
		Resource []string
	}
	var st []stmt
	add := func(buckets []string, obj bool, acts ...string) {
		for _, b := range buckets {
			r := "arn:aws:s3:::" + b
			if obj {
				r += "/*"
			}
			st = append(st, stmt{"Allow", acts, []string{r}})
		}
	}
	add(id.Read, true, "s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention", "s3:GetObjectLegalHold")
	add(id.Read, false, "s3:GetBucketVersioning", "s3:GetBucketObjectLockConfiguration", "s3:GetLifecycleConfiguration", "s3:GetBucketLocation")
	add(id.List, false, "s3:ListBucket", "s3:ListBucketVersions", "s3:ListBucketMultipartUploads")
	add(id.Write, true, "s3:PutObject", "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts")
	if len(st) == 0 {
		st = append(st, stmt{"Deny", []string{"s3:*"}, []string{"arn:aws:s3:::*"}})
	}
	b, _ := json.Marshal(struct {
		Version   string
		Statement []stmt
	}{"2012-10-17", st})
	return b
}

// minioIdentities waits for the server and makes each identity a user with
// its policy, with the server's own client inside the container.
func (s *Store) minioIdentities(ctx context.Context, ids []Identity, root [2]string) error {
	mc := func(args ...string) error {
		_, err := dockerx.Run(ctx, append([]string{"exec", s.Container, "mc", "--insecure", "--quiet"}, args...)...)
		return err
	}
	deadline := time.Now().Add(120 * time.Second)
	for mc("alias", "set", "sp", "https://127.0.0.1:9443", root[0], root[1]) != nil {
		if time.Now().After(deadline) {
			logs, _, _ := dockerx.RunOutput(ctx, "logs", "--tail", "20", s.Container)
			return fmt.Errorf("the second implementation did not answer within 120 s: %s", logs)
		}
		time.Sleep(500 * time.Millisecond)
	}
	for _, id := range ids {
		if id.Admin {
			continue
		}
		k := s.Keys[id.Name]
		for _, args := range [][]string{
			{"admin", "policy", "create", "sp", id.Name, "/tls/" + id.Name + ".policy.json"},
			{"admin", "user", "add", "sp", k[0], k[1]},
			{"admin", "policy", "attach", "sp", id.Name, "--user", k[0]},
		} {
			if err := mc(args...); err != nil {
				return fmt.Errorf("identity %s: mc %s: %w", id.Name, args[1], err)
			}
		}
	}
	return nil
}

// writeTLS writes the server's certificate and key for name where the
// implementation reads them, and returns the CA's certificate.
func writeTLS(dir, name, impl string) (string, error) {
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "throw-away test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name, "localhost"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		return "", err
	}
	kb, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	certFile, keyFile := "cert.pem", "key.pem"
	if impl == "second" {
		certFile, keyFile = "public.crt", "private.key"
	}
	for n, b := range map[string][]byte{certFile: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyFile: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb})} {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			return "", err
		}
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), nil
}
