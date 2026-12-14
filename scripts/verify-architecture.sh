#!/usr/bin/env bash
set -euo pipefail

repository_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
backend_root="$repository_root/backend"

if [[ -e "$repository_root/go.mod" || -e "$repository_root/go.sum" || -d "$repository_root/cmd" || -d "$repository_root/internal" ]]; then
  echo "root Go module or source tree is forbidden; use backend/" >&2
  exit 1
fi
if [[ ! -f "$backend_root/go.mod" || ! -f "$backend_root/go.sum" || ! -f "$backend_root/cmd/runtime/main.go" ||
  ! -f "$backend_root/internal/composition/options.go" || ! -f "$backend_root/internal/httpapi/router.go" ||
  ! -f "$backend_root/internal/httpapi/gitbroker/server.go" || ! -d "$backend_root/internal" ]]; then
  echo "backend module, runtime entry, or internal source is missing" >&2
  exit 1
fi
if find "$repository_root" -path '*/node_modules' -prune -o \( -name go.work -o -name vendor \) -print | grep -q .; then
  echo "go.work and vendored dependency source are forbidden" >&2
  exit 1
fi
module_count="$(find "$repository_root" -name go.mod -not -path '*/node_modules/*' | wc -l | tr -d ' ')"
if [[ "$module_count" != "1" ]]; then
  echo "exactly one Go module is required" >&2
  exit 1
fi
if grep -Eq '^[[:space:]]*replace([[:space:](]|$)' "$backend_root/go.mod"; then
  echo "local or remote replace directives are forbidden" >&2
  exit 1
fi
if ! grep -Eq '^[[:space:]]*github\.com/domainry/praxis-identity-sdk[[:space:]]+v[0-9]+\.[0-9]+\.[0-9]+$' "$backend_root/go.mod" ||
  rg -n 'github\.com/domainry/praxis-identity/(runtimeidentity|serviceidentity|securefile)' "$backend_root" --glob '*.go' >/dev/null; then
  echo "released Praxis Identity SDK dependency is required; Identity service packages are forbidden" >&2
  exit 1
fi
while IFS= read -r directory; do
  case "$(basename "$directory")" in
    cmd|internal) ;;
    *)
      echo "unexpected backend directory: $directory" >&2
      exit 1
      ;;
  esac
done < <(find "$backend_root" -mindepth 1 -maxdepth 1 -type d | LC_ALL=C sort)
while IFS= read -r file; do
  case "$(basename "$file")" in
    go.mod|go.sum|model.json) ;;
    *)
      echo "unexpected backend file: $file" >&2
      exit 1
      ;;
  esac
done < <(find "$backend_root" -mindepth 1 -maxdepth 1 -type f | LC_ALL=C sort)

while IFS= read -r directory; do
  case "$(basename "$directory")" in
    composition|domain|handlers|httpapi|runtimebindings) ;;
    *)
      echo "unexpected backend/internal layer: $directory" >&2
      exit 1
      ;;
  esac
done < <(find "$backend_root/internal" -mindepth 1 -maxdepth 1 -type d | LC_ALL=C sort)

if rg -n 'github\.com/domainry/praxis-git-broker/internal/(domain|handlers|httpapi|runtimebindings)(/|\")' \
  "$backend_root/cmd/runtime" --glob '*.go' >/dev/null; then
  echo "cmd/runtime may import only internal/composition from project source" >&2
  exit 1
fi
if rg -n 'github\.com/domainry/praxis-git-broker/internal/(composition|handlers|runtimebindings)(/|\")' \
  "$backend_root/internal/httpapi" --glob '*.go' >/dev/null; then
  echo "HTTP adapters may depend on domain identities, not implementation layers" >&2
  exit 1
fi
if find "$backend_root/internal/httpapi" -mindepth 1 -maxdepth 1 -type f ! -name router.go ! -name router_test.go -print | grep -q .; then
  echo "HTTP business code must live below internal/httpapi/<business-domain>" >&2
  exit 1
fi
if rg -n '^[[:space:]]*"(io|net/http)"$|type[[:space:]]+(RepositoryAuthorizer|CredentialSource|UpstreamPort|Clock)[[:space:]]+interface' \
  "$backend_root/internal/handlers" --glob '*.go' >/dev/null; then
  echo "Handlers must use one action-specific capability boundary and remain transport independent" >&2
  exit 1
fi

access_domain="$backend_root/internal/domain/gitbroker/access_event.go"
access_handler="$backend_root/internal/handlers/gitbroker/proxy.go"
access_store="$backend_root/internal/runtimebindings/gitbroker/access_audit.go"
if [[ ! -f "$access_domain" || ! -f "$access_store" ]] ||
  ! rg -q 'type RepositoryAccessEvent struct' "$access_domain" ||
  ! rg -q 'func \(RepositoryAccessEvent\) GoString\(\) string' "$access_domain" ||
  ! rg -q 'RecordRepositoryAccess\(context\.Context, domain\.RepositoryAccessEvent\)' "$access_handler" ||
  ! rg -q 'capabilities\.RecordRepositoryAccess\(ctx, event\)' "$access_handler" ||
  ! rg -q 'func \(store \*AccessAuditStore\) RecordRepositoryAccess' "$access_store"; then
  echo "Git capability use must be recorded through a typed redacted audit boundary before upstream access" >&2
  exit 1
fi
if rg -n '"(GET|POST|git-upload-pack|git-receive-pack)"' "$access_handler" >/dev/null ||
  ! rg -q 'type ProtocolMethod string' "$backend_root/internal/domain/gitbroker/model.go" ||
  ! rg -q 'type GitService string' "$backend_root/internal/domain/gitbroker/model.go"; then
  echo "Git protocol methods and services must remain closed domain constants" >&2
  exit 1
fi
if rg -n 'schema\.Column\("([^" ]*(token|secret|credential|repository_path|upstream|header|body)[^" ]*)"' "$access_store" >/dev/null; then
  echo "Git access audit schema must not persist credentials, repository paths, headers, bodies, or tokens" >&2
  exit 1
fi

echo "Praxis Git Broker architecture gate passed"

