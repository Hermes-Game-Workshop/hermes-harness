"""Reproduce the two workflow files in a separate, trusted review checkout."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))
import prepare_controls as original
import importlib.util

spec = importlib.util.spec_from_file_location("followup", HERE/"first_check.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
require = gate.require

# The non-workflow changes must be reviewed separately before generation.
DOCS = ["docs/README.md", "docs/MAINTENANCE.md", "docs/prepare_controls.py"] + ["docs/codeql/" + n for n in (
    "README.md", "scan.yml", "first_check.py", "proof.py", "test_codeql.py", "build.py")]
RECEIPTS = r"""
const outputs = results.codeql.outputs
const targets = {actions: 'actions', python: 'python', javascript: 'javascript-typescript', csharp: 'csharp'}
const uploads = new Set()
const reports = new Set()
const env = process.env
const ref = 'refs/pull/' + event.number + '/merge'
if (env.GITHUB_REF !== ref || env.GITHUB_EVENT_NAME !== 'pull_request' ||
    Object.keys(outputs).length !== 4) throw Error('Wrong scan context')
async function checkLanguage(key, lang) {
  const [language, id, source, commit, run, attempt] = JSON.parse(outputs[key])
  if (language !== lang || !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(id || '') ||
      uploads.has(id) || source !== ref || commit !== context.sha ||
      run !== env.GITHUB_RUN_ID || attempt !== env.GITHUB_RUN_ATTEMPT) {
    throw Error('Stale, missing or duplicate scan receipt. Re-run all jobs.')
  }
  uploads.add(id)
  for (let i = 0; i < 8; ++i) {
    const {data} = await github.request('GET /repos/{owner}/{repo}/code-scanning/analyses', {
      ...context.repo, sarif_id: id, per_page: 100
    })
    if (Array.isArray(data) && data.length === 0) {
      await new Promise(resolve => setTimeout(resolve, 4000))
      continue
    }
    if (!Array.isArray(data) || data.length !== 1) throw Error('Ambiguous CodeQL report')
    const row = data[0]
    const category = '/language:' + lang
    if (row.tool?.name !== 'CodeQL' || row.sarif_id !== id || row.commit_sha !== context.sha ||
        row.ref !== ref || ![category, category+'/'].includes(row.category) ||
        row.error !== '' || !(Number.isInteger(row.rules_count) && row.rules_count > 0) ||
        !Number.isInteger(row.id) || row.id < 1 || reports.has(row.id)) {
      throw Error('Unverified CodeQL analysis for ' + lang)
    }
    reports.add(row.id)
    core.info('Verified ' + lang + ' CodeQL analysis ' + row.id)
    return
  }
  throw Error('No processed CodeQL analysis for ' + lang)
}
for (const [key, lang] of Object.entries(targets)) await checkLanguage(key, lang)
""".strip()


def embedded(text):
    return "\n".join("          "+line if line else "" for line in text.splitlines())


def render(base, files):
    text = base[gate.WORKFLOW].decode()
    guard = files["docs/codeql/first_check.py"].decode()
    require(guard == (HERE/"first_check.py").read_text(encoding="utf8")
            and "$"+"{{" not in guard and "\nPY\n" not in guard and "\n'@" not in guard,
            "Untrusted guard source")
    def change(old, new, count=1):
        nonlocal text
        require(text.count(old) == count, "Unexpected template marker: " + old[:40])
        text = text.replace(old, new)
    def pins(entries):
        return json.dumps({
            "base":original.BASE, "windows":original.WINDOWS, "maintenance":"6f5ac445b9ba6c701838c4c07cd9f413d4e9dcbb",
            "repo":gate.HARNESS, "digest":gate.manifest(original.index_for(entries))
        }, sort_keys=True, separators=(",", ":"))
    change(embedded(base["docs/first_check.py"].decode()), embedded(guard), 2)
    change(pins(base), pins(files), 2)
    change("fetch-depth: 3","fetch-depth: 4",2)
    change("  pull_request:\n","  push:\n    branches: [main]\n  pull_request:\n")
    change("  baseline:\n","  baseline:\n    if: ${{ github.event_name == 'pull_request' }}\n")
    change("  windows_policy:\n","  windows_policy:\n    if: ${{ github.event_name == 'pull_request' }}\n")
    change("  verify:\n", """  codeql:
    needs: baseline
    if: ${{ !cancelled() && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || (github.event_name == 'pull_request' && needs.baseline.result == 'success')) }}
    permissions:
      contents: read
      security-events: write
    uses: ./.github/workflows/codeql.yml

  verify:
""")
    change("if: ${{ always() }}", "if: ${{ always() && github.event_name == 'pull_request' }}")
    change("needs: [baseline, windows_policy]", "needs: [baseline, windows_policy, codeql]")
    change("timeout-minutes: 3\n", "timeout-minutes: 7\n")
    change("pull-requests: read\n", "pull-requests: read\n      security-events: read\n")
    change("['baseline', 'windows_policy']", "['baseline', 'windows_policy', 'codeql']")
    marker="            const {data: current}"
    change(marker, "".join("            "+line+"\n" for line in RECEIPTS.splitlines()) + marker)
    change("if (current.state !== 'open' ||", "if (current.state !== 'open' || current.draft !== false ||")
    return text.encode()


def assemble():
    head = original.git(ROOT, "rev-parse", "HEAD").decode().strip()
    require(head == gate.FOLLOWUP, "Reproduce only on the reviewed pre-scan parent")
    base = original.get_tree(ROOT, head)
    require(len(base)==62 and original.blob(base[gate.WORKFLOW])=="f9fd3724be6156eae9995b1a4cc6649fd5136a7a",
            "Unexpected release")
    files = base.copy()
    for name in DOCS:
        source = ROOT/name
        require(source.resolve(strict=True)==source, "Linked input")
        files[name] = source.read_bytes().replace(b"\r\n", b"\n")
    files[gate.SCAN] = files["docs/codeql/scan.yml"]
    files[gate.WORKFLOW] = render(base,files)
    gate.safe_sources(files)
    for name, data in files.items():
        path = ROOT/name
        if name not in (gate.SCAN, gate.WORKFLOW):
            require(path.resolve(strict=True)==path and path.read_bytes().replace(b"\r\n", b"\n")==data,
                    "Source differs from the reviewed tree")
    return files


def main():
    files=assemble()
    for name in (gate.SCAN,gate.WORKFLOW):
        path=ROOT/name
        require(path.resolve()==path and not path.is_symlink(),"Unexpected destination")
        if path.exists() and path.read_bytes()!=files[name]:
            require(name==gate.WORKFLOW and original.blob(path.read_bytes())=="f9fd3724be6156eae9995b1a4cc6649fd5136a7a",
                    "Use a fresh checkout for regeneration")
        path.write_bytes(files[name])
        print(name, original.blob(files[name]))
    print("Prepared",len(files),"files. No publication or settings change.")


if __name__=="__main__":
    main()
