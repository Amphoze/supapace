package reach

// dashServedAPI is the API routes Studio serves (studio/routes.tsv, class
// served), each with the method it is probed with (GET where it answers GET,
// else its first), and the served server function. The suite runs on the
// node without the source tree, so this is a copy; the !reach self-test
// holds it against the file. A route a later patch hides is answered 401 all
// the same without a valid assertion.
var dashServedAPI = [][2]string{
	{"GET", "/api/connect/"}, {"POST", "/api/edge-functions/test"}, {"GET", "/api/enabled-features-overrides"}, {"GET", "/api/get-ip-address"},
	{"GET", "/api/get-utc-time"}, {"POST", "/api/parse-query"},
	{"GET", "/api/platform/auth/$ref/config"}, {"POST", "/api/platform/auth/$ref/invite"}, {"POST", "/api/platform/auth/$ref/magiclink"},
	{"POST", "/api/platform/auth/$ref/recover"}, {"POST", "/api/platform/auth/$ref/users/"}, {"DELETE", "/api/platform/auth/$ref/users/$id/"},
	{"GET", "/api/platform/database/$ref/pooling"},
	{"GET", "/api/platform/deployment-mode"}, {"GET", "/api/platform/organizations/"}, {"POST", "/api/platform/pg-meta/$ref/query/"},
	{"GET", "/api/platform/profile/"}, {"GET", "/api/platform/projects/"}, {"GET", "/api/platform/projects/$ref/"},
	{"POST", "/api/platform/projects/$ref/api-keys/temporary"},
	{"GET", "/api/platform/projects/$ref/config/"}, {"GET", "/api/platform/projects/$ref/config/postgrest"},
	{"GET", "/api/platform/projects/$ref/config/secrets/update-status"}, {"GET", "/api/platform/projects/$ref/content/"},
	{"GET", "/api/platform/projects/$ref/content/count"}, {"GET", "/api/platform/projects/$ref/content/folders/"},
	{"GET", "/api/platform/projects/$ref/content/folders/$id"}, {"GET", "/api/platform/projects/$ref/content/item/$id"},
	{"GET", "/api/platform/projects/$ref/databases"}, {"PATCH", "/api/platform/projects/$ref/db-password"},
	{"GET", "/api/platform/projects/$ref/infra-monitoring"},
	{"GET", "/api/platform/projects/$ref/run-lints"}, {"GET", "/api/platform/projects/$ref/settings"},
	{"GET", "/api/platform/props/org/$slug"}, {"GET", "/api/platform/props/project/$ref/"},
	{"GET", "/api/platform/props/project/$ref/api"}, {"GET", "/api/v1/projects/$ref/api-keys"},
	{"GET", "/api/v1/projects/$ref/api-keys/$id"}, {"GET", "/api/v1/projects/$ref/config/auth/signing-keys/"},
	{"GET", "/api/v1/projects/$ref/database/migrations"},
	{"GET", "/api/v1/projects/$ref/functions/"}, {"GET", "/api/v1/projects/$ref/functions/$slug/"}, {"GET", "/api/v1/projects/$ref/secrets"}, {"GET", "/api/v1/projects/$ref/types/typescript"},
	{"GET", "/_serverFn/13355c4bebdb166d8b90dd1232f8a7ed9810ba1819821acf01f1db6947e845ee"},
}
