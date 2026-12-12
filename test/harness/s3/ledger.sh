#!/bin/sh
# ledger.sh — a fleet's ledger store for the fleet harness (make fleet-up; make
# fleet-down removes what it made).
#
#   LEDGER_DIR=… NODE_IMAGE=… LEDGER_IMAGE=name@digest CLIENT_IMAGE=name@digest \
#   FLEET_S3=standin|second LEDGER_NODES="node…" BIN=… test/harness/s3/ledger.sh
#
# The store (LEDGER_C, by default sp-fleet-ledger) runs LEDGER_IMAGE (the
# implementation FLEET_S3 names) on the lab network LEDGER_C-net (LEDGER_SUBNET, a
# /25, by default 10.215.0.0/25; the store at .10). Unlike
# a node's lab networks, this one is internal but gives this machine an address
# (.1): the coordinator runs here. Each node of LEDGER_NODES joins it at .20, .21,
# … and resolves ledger.sp.test to the store. TLS from a harness CA made in a
# throw-away container of the node image. The bucket sp-ledger is made as a
# ledger's: versioned, without object lock, deletes denied to every credential
# by a bucket policy; with the client of CLIENT_IMAGE (the second
# implementation's image, which carries one), on the network. Identities:
# admin, ledger-write (get, list, put), ledger-read (get, list; the
# coordinator's) and, for each node of LEDGER_NODES, ledger-read-NODE (get,
# list): each node is given a read credential of its own.
# LEDGER_DIR receives endpoint, addr, bucket, ca.pem, the ledger keys files and, for
# the suite's cases that grant a node's credential a write or a delete for a
# while (the second implementation only: policies ledger-write and
# ledger-delete; the bucket policy binds only requests without a credential
# there), admin.keys and client-image.
set -eu
: "${LEDGER_DIR:?}" "${NODE_IMAGE:?}" "${LEDGER_IMAGE:?}" "${CLIENT_IMAGE:?}" "${FLEET_S3:?}" "${BIN:?}"
C=${LEDGER_C:-sp-fleet-ledger} SUBNET=${LEDGER_SUBNET:-10.215.0.0/25}
NAME=ledger.sp.test PORT=9443 NET=$C-net PREFIX=${SUBNET%.*} ADDR=${SUBNET%.*}.10
die() {
	echo "ledger setup: $*" >&2
	exit 1
}
case $FLEET_S3 in
standin | second) ;;
*) die "FLEET_S3=$FLEET_S3: the implementations are standin and second" ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/tls" "$LEDGER_DIR"
chmod 0700 "$LEDGER_DIR"

docker run --rm --label supapace.test=1 --network none --entrypoint sh "$NODE_IMAGE" -c '
	set -e
	cd "$(mktemp -d)"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3650 -subj "/CN=supapace ledger harness CA" \
		-addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign -keyout ca.key -out ca.pem 2>/dev/null
	openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout key.pem -out req.pem 2>/dev/null
	printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n" "$1" >ext
	openssl x509 -req -in req.pem -CA ca.pem -CAkey ca.key -days 3650 -extfile ext -out cert.pem 2>/dev/null
	tar -cf - ca.pem cert.pem key.pem' sh "$NAME" | tar -xf - -C "$tmp/tls"

rnd() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
readers=ledger-read
for node in ${LEDGER_NODES:-}; do
	readers="$readers ledger-read-$node"
done
for r in admin ledger-write $readers; do
	printf '%s\n%s\n' "$(rnd 10)" "$(rnd 20)" >"$tmp/$r.keys"
done
key() { sed -n "$2p" "$tmp/$1.keys"; }

docker network create --label supapace.test=1 --internal --subnet "$SUBNET" "$NET" >/dev/null ||
	die "cannot create $NET on $SUBNET (make fleet-down first)"
if [ "$FLEET_S3" = standin ]; then
	ident() { printf '{"name":"%s","credentials":[{"accessKey":"%s","secretKey":"%s"}],"actions":[%s]}' "$1" "$(key "$1" 1)" "$(key "$1" 2)" "$2"; }
	ids="$(ident admin '"Admin","Read","List","Tagging","Write"'),$(ident ledger-write '"Read:sp-ledger","List:sp-ledger","Write:sp-ledger"')"
	for r in $readers; do
		ids="$ids,$(ident "$r" '"Read:sp-ledger","List:sp-ledger"')"
	done
	printf '{"identities":[%s]}' "$ids" >"$tmp/tls/s3.json"
	docker create --label supapace.test=1 --name "$C" --network "$NET" --ip "$ADDR" --memory 1g --tmpfs /data:size=512m \
		--entrypoint weed "$LEDGER_IMAGE" mini -dir=/data -ip=127.0.0.1 -ip.bind=0.0.0.0 -s3.port.https="$PORT" \
		-s3.cert.file=/tls/cert.pem -s3.key.file=/tls/key.pem -s3.config=/tls/s3.json >/dev/null
else
	mv "$tmp/tls/cert.pem" "$tmp/tls/public.crt"
	mv "$tmp/tls/key.pem" "$tmp/tls/private.key"
	docker create --label supapace.test=1 --name "$C" --network "$NET" --ip "$ADDR" --memory 1g --tmpfs /data:size=512m \
		-e MINIO_ROOT_USER="$(key admin 1)" -e MINIO_ROOT_PASSWORD="$(key admin 2)" -e MINIO_BROWSER=off \
		--entrypoint minio "$LEDGER_IMAGE" server /data --address ":$PORT" --certs-dir /tls --quiet >/dev/null
fi
chmod 0644 "$tmp/tls/"*
docker cp "$tmp/tls/." "$C:/tls" >/dev/null
docker start "$C" >/dev/null

# mc ARGS…: the client on the ledger's network, the admin keys as alias "l".
mc() {
	docker run --rm --label supapace.test=1 --network "$NET" -v "$tmp:/w:ro" \
		-e MC_HOST_l="https://$(key admin 1):$(key admin 2)@$ADDR:$PORT" --entrypoint mc "$CLIENT_IMAGE" --insecure --quiet "$@"
}
i=0
until mc ls l >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -le 60 ] || die "the ledger store did not answer within 120 s: $(docker logs --tail 20 "$C" 2>&1)"
	sleep 2
done
mc mb l/sp-ledger >/dev/null || die "mb: the bucket was not made"
mc version enable l/sp-ledger >/dev/null || die "versioning was not enabled"
printf '%s' '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":"*","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::sp-ledger/*"]}]}' >"$tmp/deny.json"
chmod 0644 "$tmp/deny.json"
mc anonymous set-json /w/deny.json l/sp-ledger >/dev/null || die "the deny policy was not set"
if [ "$FLEET_S3" = second ]; then
	pol() {
		w=''
		[ "$1" = 0 ] || w=',"s3:PutObject"'
		printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectVersion"%s],"Resource":["arn:aws:s3:::sp-ledger/*"]},{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions","s3:GetBucketVersioning","s3:GetBucketObjectLockConfiguration","s3:GetLifecycleConfiguration"],"Resource":["arn:aws:s3:::sp-ledger"]}]}' "$w"
	}
	pol 1 >"$tmp/ledger-write.json"
	pol 0 >"$tmp/ledger-read.json"
	printf '%s' '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:DeleteObject","s3:DeleteObjectVersion"],"Resource":["arn:aws:s3:::sp-ledger/*"]}]}' >"$tmp/ledger-delete.json"
	chmod 0644 "$tmp/"*.json
	for r in ledger-write ledger-read ledger-delete; do
		mc admin policy create l "$r" "/w/$r.json" >/dev/null || die "policy $r was not made"
	done
	for r in ledger-write $readers; do
		p=ledger-read
		[ "$r" != ledger-write ] || p=ledger-write
		if ! { mc admin user add l "$(key $r 1)" "$(key $r 2)" >/dev/null && mc admin policy attach l "$p" --user "$(key $r 1)" >/dev/null; }; then
			die "identity $r was not made"
		fi
	done
	install -m 0600 "$tmp/admin.keys" "$LEDGER_DIR/admin.keys"
	printf '%s\n' "$CLIENT_IMAGE" >"$LEDGER_DIR/client-image"
fi

cp "$tmp/tls/ca.pem" "$LEDGER_DIR/ca.pem"
for r in ledger-write $readers; do
	install -m 0600 "$tmp/$r.keys" "$LEDGER_DIR/$r.keys"
done
printf 'https://%s:%s\n' "$NAME" "$PORT" >"$LEDGER_DIR/endpoint"
printf 'sp-ledger\n' >"$LEDGER_DIR/bucket"
printf '%s:%s\n' "$ADDR" "$PORT" >"$LEDGER_DIR/addr"

n=20
for node in ${LEDGER_NODES:-}; do
	docker network connect --ip "$PREFIX.$n" "$NET" "$node"
	docker exec "$node" sh -c "echo '$ADDR $NAME' >>/etc/hosts"
	n=$((n + 1))
done
echo "ledger setup: $C ($FLEET_S3) at $ADDR, port $PORT ($NAME); files in $LEDGER_DIR"
