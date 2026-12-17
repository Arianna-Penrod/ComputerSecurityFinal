# ComputerSecurityFinal

This project compares encryption granularity in end-to-end encrypted Git. It
extends [SecureGit](SecureGit_tool/README.md) (from "End-to-End Encrypted Git
Services", ACM CCS 2025) with a whole-file encryption mode. It then benchmarks
three methods on the same cryptographic setup:

| Method | Flag | Encrypts |
|---|---|---|
| SGitLine | `--line` | Only the changed lines |
| SGitChar | `--char` | Only the changed characters |
| Whole-file | `--whole` | The entire changed file (added for this project) |

## Repository layout

```
SecureGit_tool/
  extracted/securegit/       Modified SecureGit source used by the benchmark
  securegit-0.7.0-py3-none-any.whl   Original SecureGit package
scripts/
  benchmark.py               Runs the experiments and writes a CSV
  plot_results.py            Turns a CSV into graphs and summary.csv
results/
  final_text_10_trials_*/    CSV used for the final report
  graphs/benchmark_text_10_trials/   Graphs and summary.csv for that CSV
  benchmark_*.csv            Earlier trial runs
datasets/                    Example input
requirements.txt             Pinned Python dependencies
```

The main changes to SecureGit are in `SecureGit_tool/extracted/securegit/`:
- `commands/add_cmd.py` adds the `--whole` mode.
- `core/repo_operation.py` adds `enc_whole_diff` and `dec_whole_diff`.
- `commands/clone_cmd.py` checks commit signatures against a trusted owner key
  (`--owner-pub`) during clone.

## Setup

You need Git and Python 3. The results were produced with Python 3.14.

```bash
cd ComputerSecurityFinal
python3 -m venv venv
source venv/bin/activate
pip install SecureGit_tool/securegit-0.7.0-py3-none-any.whl
pip install -r requirements.txt
```

Install the wheel first. `requirements.txt` lists `securegit==0.7.0`, and pip
can only find that package in the local wheel. The benchmark itself always runs
the modified source in `SecureGit_tool/extracted`, not the installed wheel.

## Create the keys

The benchmark needs two ECC key pairs in a `keys/` folder: one for encryption
and one for signing. Private keys are not included in this repository. Create
them with SecureGit's `keygen` command:

```bash
mkdir -p keys
export PYTHONPATH="$PWD/SecureGit_tool/extracted"
python -m securegit.cli keygen --privkey-out keys/enc_priv.der  --pubkey-out keys/enc_pub.der
python -m securegit.cli keygen --privkey-out keys/sign_priv.der --pubkey-out keys/sign_pub.der
```

Do not commit the `keys/` folder.

## Run the benchmark

Run every command from the repository root.

To reproduce the final results (text dataset, 4 sizes, 10 trials):

```bash
python scripts/benchmark.py --datasets text --sizes 1 10 100 1024 --trials 10
```

For a quick check that everything works:

```bash
python scripts/benchmark.py --sizes 1 --trials 1
```

Options:
- `--sizes`: starting file sizes in KiB (default `1`)
- `--trials`: repetitions per size (default `1`)
- `--datasets`: `text`, `code` or both (default `text`)

Each trial creates temporary plaintext and encrypted repositories and a local
bare remote. It then runs five versions of the file: initial, one character
changed, one line changed, 10 lines inserted, and those 10 lines deleted. Every
version is checked for exact recovery, both by direct decryption and by a fresh
verified clone. The run stops if any check fails.

Results are written to `results/benchmark_<timestamp>.csv`.

## Make the graphs

```bash
python scripts/plot_results.py results/benchmark_<timestamp>.csv
```

With no argument, the script uses the newest `results/benchmark_*.csv`. Graphs
and a `summary.csv` (median, mean, standard deviation and quartiles per metric)
are saved in `results/graphs/<csv name>/`, with one folder per dataset and size.

To regenerate the graphs from the final report:

```bash
python scripts/plot_results.py results/final_text_10_trials_20261207_164857/benchmark_text_10_trials.csv
```

## Measured metrics

| Column | Meaning |
|---|---|
| `add_ms` | Encrypt and stage the change (`securegit add`) |
| `sign_commit_ms` | Sign and commit (`securegit commit`) |
| `verify_ms` | Check the commit signature |
| `decrypt_ms` | Decrypt and rebuild the file |
| `ciphertext_bytes` | Size of the encrypted file |
| `packed_history_bytes` | Packed size of the full encrypted history |
| `update_pack_bytes` | Packed size of only the new commit |
| `local_push_ms` | `git push` to the local remote |
| `verified_clone_ms` | Fresh clone with signature checks and full recovery |
| `correctness`, `key_recovery` | PASS if the file and key were recovered exactly |

## Notes and limitations

- The remote is a local bare repository (`file://`), so push and clone times
  leave out network costs.
- `add_ms`, `sign_commit_ms` and `verified_clone_ms` time a separate Python
  process each, so they include Python startup time.
- The datasets are artificial: 64-byte ASCII records in one file.
