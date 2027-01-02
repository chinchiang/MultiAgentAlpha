# ML-BOM for the self-hosted model weights (governance item G-7)

The report (Part VI, section 16; Part X, G-7) requires that the weights behind the self-hosted
endpoints are recorded in a CycloneDX 1.6 or later ML-BOM with their source, hashes and licence,
that the BOM is signed (cosign or NGC), and that only safetensors is loaded. Since 2026-10-06 the
production self-hosted model is GLM on the on-prem gateway (`config/mara.yaml` `glm-reviewer`); the
DeepSeek and Nemotron entries remain for the example configurations. This document describes how
the prototype does it and why every entry is still pending in this repository.

## 1. Pieces

| piece | role |
|---|---|
| `sbom/models.yaml` | manifest the platform team fills: one entry per self-hosted model (`model_id` = the `model` field in `config/mara.yaml`), official source, licence, format, serving stack, signature method, per-file SHA-256 |
| `scripts/ml_bom.py` | `hash-dir`, `registry-hashes`, `build`, `validate`, `verify`, `verify-deployment`, `verify-signature`, `sign-command`, `check` |
| `src/mara/mlbom.py` | the library behind the script, policy P7, the pipeline's audit entry and governance check G-7 |
| `sbom/ml-bom.cdx.json` | the ML-BOM built from the manifest (committed; CI rebuilds it and fails on drift) |
| `src/mara/groundtruth/cyclonedx/` | vendored CycloneDX 1.6 JSON schema (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`) used by `validate` and the tests |
| policy P7 `ml-bom` | with `ml_bom.required: true`, every self-hosted model (`GLOSSARY.md`, **Self-hosted model**) must have a complete component; with `require_signature: true`, the Sigstore bundle must exist and its message digest must be the BOM's SHA-256 (offline, on every config load); a review then verifies the signature and its signer with the locked cosign and is incomplete (`ml_bom_signature_unverified`) when that fails |
| `sbom/examples/ml-bom.example.cdx.json` | a complete component built from two synthetic stand-in files (labelled `mara:example`), used by `config/examples/ml-bom-required.yaml` and the tests; not real weights |

## 2. What a complete component looks like

Each self-hosted model is a `machine-learning-model` component:

- `name`, `version`, `licenses` (SPDX id when one exists, else the licence name);
- `hashes`: one SHA-256, the digest of the sorted `sha256  path` lines of every file (the same
  text `sha256sum` prints), so the component hash changes when any file changes;
- nested `components` of type `file`, one per file, each with its SHA-256 and size;
- `externalReferences`: `distribution` (where the weights were downloaded from), `vcs`, `license`;
- `modelCard.modelParameters` (`architectureFamily`, `modelArchitecture`);
- `properties` under the `mara:` prefix: `model-id`, `family`, `format` (always `safetensors`),
  `serving` (the serving stack as the manifest names it, e.g. `vllm` or `nim`; free text, not
  checked), `signature` (`cosign-keyless` or `ngc`, plus identity, issuer and bundle path), `status`
  (`complete` or `pending`), `file-count`, `note`.

`component_problems()` lists what is missing; a component is complete only when the list is empty.
Pickle-based checkpoints (`.bin`, `.pt`, `.pth`, `.pkl`, `.pickle`, `.ckpt`) are refused both when
hashing a directory and when they appear in a BOM, so a BOM cannot bless a pickle file.

## 3. Procedure for the platform team

1. Download the weights from the official source only (the `source.url` in the manifest) and pin
   the revision. For NGC-distributed models keep NGC's own signature check on the download host.
2. Get the per-file hashes. The quickest way needs no weight download at all: on any host that can
   reach huggingface.co,

   ```
   python3 scripts/ml_bom.py registry-hashes --model-id deepseek-v3.2 --revision <commit or tag> --write-manifest sbom/models.yaml
   ```

   resolves the revision to a commit, lists the repository tree at that commit, takes the SHA-256
   Hugging Face already stores for every LFS file (the weights; the LFS object id is the SHA-256 of
   the content, identical to what `hash-dir` computes on a download), fetches and hashes the small
   git-stored files (`config.json`, tokenizer files; capped at 50 MB each), refuses pickle
   checkpoints and any source that is not `https://huggingface.co/<org>/<name>`, and writes `files:`
   plus `source.revision` (the resolved commit) into the manifest. Set `HF_TOKEN` for a gated
   repository. Alternatively, on the download host:

   ```
   python3 scripts/ml_bom.py hash-dir /srv/models/deepseek-v3.2 --model-id deepseek-v3.2 --write-manifest sbom/models.yaml
   ```

   For NGC-distributed weights use NGC's checksum list or `hash-dir`; `registry-hashes` deliberately
   refuses a `source.kind` other than `huggingface`. Then fill `signature.identity` and
   `signature.issuer`. Either way `verify` on the inference host (step 6) is what proves the served
   bytes match: the registry route pins what the official repository holds, `verify` pins what is on
   disk.
3. Build and validate:

   ```
   python3 scripts/ml_bom.py build --manifest sbom/models.yaml --out sbom/ml-bom.cdx.json
   python3 scripts/ml_bom.py validate --bom sbom/ml-bom.cdx.json --manifest sbom/models.yaml
   ```

   `build` refuses a pending entry unless `--allow-pending` is given, which is how the committed
   BOM was produced.
4. Sign the BOM with the locked cosign (keyless, interactive OIDC flow):

   ```
   python3 scripts/ml_bom.py sign-command --bom sbom/ml-bom.cdx.json
   ```

   prints `<tool directory>/bin/cosign sign-blob --bundle sbom/ml-bom.cdx.json.sigstore.json sbom/ml-bom.cdx.json`, the
   locked cosign, and on stderr a comment on the OIDC flow and the config keys to set.
   Commit the bundle next to the BOM.
5. In `config/mara.yaml` set `ml_bom.required: true`, `require_signature: true`,
   `certificate_identity` and `certificate_oidc_issuer`. From then on policy P7 refuses the
   configuration when a self-hosted model has no complete component or the bundle is missing, and
   governance check G-7 turns green.
6. On every inference host, before serving:

   ```
   python3 scripts/ml_bom.py verify-signature --bom sbom/ml-bom.cdx.json --bundle sbom/ml-bom.cdx.json.sigstore.json \
       --certificate-identity <identity> --certificate-oidc-issuer <issuer>
   python3 scripts/ml_bom.py verify --bom sbom/ml-bom.cdx.json --model-id deepseek-v3.2 --weights /srv/models/deepseek-v3.2
   ```

   `verify` re-hashes the directory and reports files missing on disk, files not in the BOM, hash
   mismatches and a component digest that no longer matches its own file list.

Before serving, the deployment job runs `scripts/ml_bom.py verify-deployment` with its `--config`, `--model-id`,
`--revision` and `--weights`. Supply the revision independently from the deployment record. Both enforcement flags
must be on. Keep the successful JSON output beside the gateway deployment record and refuse promotion on any
failure. This checks files on the inference host. It cannot attest which files a remote gateway has loaded.

## 4. What the review records

The pipeline reads the BOM at start-up and writes one entry per self-hosted model into the report's
`ml_bom` (model id, status, component name and version, digest), and with `require_signature` the
verification result into its `ml_bom_signature`; `report.md` shows both under "Model provenance". The digest identifies the declared weights. When a signature is
required, verification precedes even the context window request. Failure skips the model rounds and leaves an
incomplete review. G-7 requires both enforcement flags and a verified signature for self-hosted models.

## 5. Why the entries are pending here

This repository does not host the weights, and the environment the prototype was written in could
not reach huggingface.co, hf-mirror or NGC to fetch registry hashes (`registry-hashes` exists for
that reason and was tested against a simulated registry; its first real run has to happen on a host
with access). The manifest therefore carries
the source and licence for DeepSeek-V3.2 (the Hugging Face repository `deepseek-ai/DeepSeek-V3.2`, with its GitHub
repository as `vcs`, MIT; Appendix B item 20 confirmed on 2026-10-06 that the V4 weights are published at the Hugging
Face repository `deepseek-ai/DeepSeek-V4-Pro` (MIT, safetensors; source A78), but the manifest has no V4 entry) and
Nemotron 3 Super (the NVIDIA Nemotron Open Model License, the name its Hugging Face model card gives, Appendix B item
21, closed 2026-10-06; the licence text is still unread, item 39, and the repository the deployment downloads from is
not recorded) with empty `files:`. The BOM is built with `--allow-pending`, its components are marked
`mara:status=pending`, policy P7 reports them, and governance check G-7 fails naming the production model and the
procedure above. The GLM entry carries no source, revision or licence at all: the platform team that runs the on-prem
gateway has to record what it deployed, and nothing was filled in from guesswork. The cold standbys use the gateway's
`deepseek` model (since 2026-10-07 the same endpoint and key as GLM; the gateway does not name the release behind the
alias). If it is a V4 build, Appendix B item 20 has confirmed where V4 is published (`deepseek-ai/DeepSeek-V4-Pro`,
A78), but not which release the gateway serves; it has no entry yet and needs one, with that release confirmed, before a
standby swap makes it a production model. No placeholder hash was written anywhere; hashes appear only once someone has
computed them.

## 6. Schema provenance

The three schema files were fetched on 2026-09-12 from
`https://raw.githubusercontent.com/CycloneDX/specification/master/schema/` (the GitHub API to pin a
commit was not reachable from the authoring environment). SHA-256 of the vendored files:

| file | sha256 |
|---|---|
| `bom-1.6.schema.json` | `18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d` |
| `spdx.schema.json` | `ea6e844ee6fba1e93473d94834d0ee0996970533497935f932f73d488ffdf4a3` |
| `jsf-0.82.schema.json` | `8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae` |

`validate` uses `jsonschema` (a dev dependency) with the two `$ref` targets resolved to the vendored
copies, so validation never fetches anything.

## 7. Verification

`tests/test_ml_bom.py` covers hashing (pickle refused, safetensors required), the manifest round
trip, schema validity of the built BOM, `component_problems` for each missing piece, `verify` on a
tampered and on an extra file, the cosign command line against a fake cosign in `MARA_TOOLS_DIR`,
policy P7 in its three states, governance G-7 on this repository (FAIL naming the production on-prem model
`glm`, whose entry is pending, and the procedure to complete it; the BOM also still lists the pending
DeepSeek-V3.2 and Nemotron 3 Super entries of the former panel) and on a repository with a complete BOM
(PASS), and the pipeline's audit entry.

## Deployment drift checks

On a trusted inference host, run the following after approval and before each restart. Supply MODEL and REVISION
from the release record. Freeze the weights directory during verification and keep it immutable while serving.

```bash
python scripts/ml_bom.py verify-deployment --config "$CONFIG" --model-id "$MODEL" --revision "$REVISION" \
  --weights "$WEIGHTS" --save-baseline "$RECORD"
python scripts/ml_bom.py verify-deployment --config "$CONFIG" --model-id "$MODEL" --revision "$REVISION" \
  --weights "$WEIGHTS" --baseline "$RECORD"
```

The first command creates a record once. Store it read-only outside the model directory with the signed release.
The second re-verifies the signature, model ID, revision and files, then compares both digests against that record.
On nonzero exit, stop promotion and alert the deployment owner. For rollback, restore the previous immutable
directory, signed BOM and approved record, repeat the comparison and check the serving gateway's version before routing traffic.
A local file check cannot observe a remote server's memory. Record the gateway check separately.
