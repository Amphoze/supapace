package store

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// released pins the content of every schema file a released build has run: a
// database that ran one never runs it again, so a change to it reaches no
// such database. A schema change is a new migration; its predecessor's hash
// is added here with it. Never change a hash already here.
var released = map[string]string{
	"schema.sql":       "cb609f049301af39c9a3f5375518d2716e228649200fe68060b83795eed62dd2",
	"migration_2.sql":  "7905703afb37a0dc3648d66757003d63116d1c05e4b40799bb45ae5b135f54f2",
	"migration_3.sql":  "9fcdd001135687d4b67bd843b10b69ac9b28e33638f7c2c961a57bd8820acccc",
	"migration_4.sql":  "25430d88f27f535007a4a7d1b17b5b4806808d0c2f6179f7f4b4f960396ffc76",
	"migration_5.sql":  "dfc516d9f5118d86aa50d046ced2d72e68c94f252e5de56b71ea04b971ebf71a",
	"migration_6.sql":  "b97bfe9f9851b1ba5f118d76f87bcfd96849a1fe63bfcc606c9c13e951c09499",
	"migration_7.sql":  "18b8555b57ecbb128750179c643545ac4603eadc3b0eb9e55024ccd3b4cbc5a9",
	"migration_8.sql":  "4fab505df2094b94cac69fb3805831446f80b93bd35f17515c7f649a3047f907",
	"migration_9.sql":  "ca76811f4df86fa39eb045cf110d97e58043d6a7edfc8beede802bf39ee61e5c",
	"migration_10.sql": "95aeb94181134e5080d72a98867b8fe41a8814fc66c675c92bdd5f4ce6c3fc62",
	"migration_11.sql": "0d8317f9d8d50aaf77be3a52fa661bd1c559b041c5f74c07ea2a6d8996f805b3",
	"migration_12.sql": "13349862dd8df819e068e7d653056f25ba0880b2013928b63f5d606ceb375e3c",
}

func TestReleasedSchemaFilesAreNotEdited(t *testing.T) {
	check := func(name string, b []byte) {
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != released[name] {
			t.Errorf("%s was edited after its release (sha256 %s): put the change in a new migration", name, got)
		}
	}
	check("schema.sql", []byte(schemaSQL))
	for i, name := range migrations {
		if _, ok := released[name]; !ok {
			if i != len(migrations)-1 {
				t.Errorf("%s is not the newest migration and has no pinned hash", name)
			}
			continue
		}
		b, err := migrationFiles.ReadFile(name)
		must(t, err)
		check(name, b)
	}
}
