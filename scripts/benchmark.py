"""SecureGit experiment runner. Save as scripts/benchmark.py in CompSecFinalProj."""
import argparse
import csv
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from datetime import datetime
from time import perf_counter

METHODS = ('line', 'char', 'whole')
IDENTITY = 'benchmark-user'
FIELDS = ('dataset', 'initial_kib', 'trial', 'method', 'operation',
          'plaintext_bytes', 'add_ms', 'sign_commit_ms', 'verify_ms',
          'decrypt_ms', 'ciphertext_bytes', 'packed_history_bytes',
          'update_pack_bytes', 'local_push_ms', 'verified_clone_ms',
          'correctness', 'key_recovery')


def run(args, *, cwd, env, data=None):
    start = perf_counter()
    result = subprocess.run([str(a) for a in args], cwd=cwd, env=env,
                            input=data, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    elapsed = (perf_counter() - start) * 1000
    if result.returncode:
        raise RuntimeError(f"Command failed: {args}\n"
                           f"{result.stdout.decode(errors='replace')}\n"
                           f"{result.stderr.decode(errors='replace')}")
    return result.stdout, elapsed


def dataset_versions(kib, kind):
    # Every initial record is exactly 64 ASCII bytes, including LF.
    def record(i, fill='x'):
        if kind == 'code':
            prefix, suffix = f'v{i:08d} = "', '"\n'
        else:
            prefix, suffix = f'record_{i:08d}: ', '\n'
        return (prefix + fill * (64 - len(prefix) - len(suffix)) + suffix).encode('ascii')

    lines = [record(i) for i in range(kib * 1024 // 64)]
    yield 'initial', b''.join(lines)
    # Same single-character substitution for each method.
    lines[1] = lines[1].replace(b'x', b'y', 1)
    yield 'one_character', b''.join(lines)
    # A different line, with the entire payload replaced.
    lines[2] = record(2, 'z')
    yield 'one_line', b''.join(lines)
    # Insert ten new, distinct lines; then delete exactly those lines.
    position = len(lines) // 2
    lines[position:position] = [record(90000000 + i) for i in range(10)]
    yield 'insert_10_lines', b''.join(lines)
    del lines[position:position + 10]
    yield 'delete_10_lines', b''.join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sizes', type=int, nargs='+', default=[1])
    parser.add_argument('--trials', type=int, default=1)
    parser.add_argument('--datasets', choices=['text', 'code'], nargs='+', default=['text'])
    args = parser.parse_args()
    if args.trials < 1 or any(x < 1 for x in args.sizes):
        parser.error('Sizes (KiB) and trials must be positive.')

    root = Path(__file__).resolve().parent.parent
    source = root / 'SecureGit_tool' / 'extracted'
    if not (source / 'securegit' / 'cli.py').is_file():
        raise SystemExit(f'Modified SecureGit source not found: {source}')
    sys.path.insert(0, str(source))
    env = os.environ.copy()
    env['PYTHONPATH'] = str(source) + (os.pathsep + env['PYTHONPATH'] if env.get('PYTHONPATH') else '')
    env['GIT_AUTHOR_NAME'] = env['GIT_COMMITTER_NAME'] = IDENTITY
    env['GIT_AUTHOR_EMAIL'] = env['GIT_COMMITTER_EMAIL'] = 'benchmark@example.invalid'
    env['GIT_TERMINAL_PROMPT'] = '0'
    env['GIT_CONFIG_NOSYSTEM'] = '1'
    env['GIT_CONFIG_GLOBAL'] = os.devnull
    for variable in ('GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_COMMON_DIR', 'GIT_CONFIG_COUNT', 'GIT_CONFIG_PARAMETERS'):
        env.pop(variable, None)
    os.umask(0o077)

    # Imports use the modified source rather than the installed original wheel.
    from git import Repo
    from Crypto.PublicKey import ECC
    from securegit.core.Git_command import get_git_diff_name
    from securegit.core.crypto_tool import verify_commit, verify_publickey
    from securegit.core.repo_operation import dec_line_diff, dec_patch_diff, dec_whole_diff
    decryptors = {'line': dec_line_diff, 'char': dec_patch_diff, 'whole': dec_whole_diff}

    keys = root / 'keys'
    enc_pub = keys / 'enc_pub.der'
    enc_priv = keys / 'enc_priv.der'
    sign_pub = keys / 'sign_pub.der'
    sign_priv = keys / 'sign_priv.der'
    for path in (enc_pub, enc_priv, sign_pub, sign_priv):
        if not path.is_file():
            raise SystemExit(f'Missing key file: {path}')
    owner_bytes = sign_pub.read_bytes()
    owner_key = ECC.import_key(owner_bytes).public_key()

    def sg(*command, cwd=root):
        return run([sys.executable, '-m', 'securegit.cli', *command], cwd=cwd, env=env)

    def git(repo, *command, data=None):
        return run(['git', '-C', repo, *command], cwd=root, env=env, data=data)

    def pack_size(repo, previous=None, head='HEAD'):
        command = ['pack-objects', '--stdout', '--revs', '--delta-base-offset']
        revisions = head + '\n'
        if previous is not None:
            command.append('--thin')
            revisions += '^' + previous + '\n'
        blob, _ = git(repo, *command, data=revisions.encode('ascii'))
        return len(blob)

    # Verify that the modified CLI is actually available before starting.
    help_add, _ = sg('add', '--help')
    help_clone, _ = sg('clone', '--help')
    if b'--whole' not in help_add or b'--owner-pub' not in help_clone:
        raise SystemExit('The modified add/clone commands are not loaded.')

    results = root / 'results'
    results.mkdir(exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S_%f')
    csv_path = results / f'benchmark_{timestamp}.csv'
    print(f'Results: {csv_path}', flush=True)
    with csv_path.open('x', newline='') as out:
        writer = csv.DictWriter(out, fieldnames=FIELDS)
        writer.writeheader()
        out.flush()
        for kind in args.datasets:
            filename = 'dataset.py' if kind == 'code' else 'dataset.txt'
            for kib in args.sizes:
                for trial in range(1, args.trials + 1):
                    # Rotate execution order to reduce systematic warm-up bias.
                    offset = (trial - 1) % len(METHODS)
                    for method in METHODS[offset:] + METHODS[:offset]:
                        with tempfile.TemporaryDirectory(prefix='securegit_bench_') as tmp:
                            work = Path(tmp)
                            plain = work / method
                            cipher = work / (method + '_cipher')
                            sym = work / 'experiment.key'
                            remote = work / 'remote.git'
                            decoded = work / 'decoded'
                            decoded.mkdir()
                            sg('init', method, '--key-path', sym, cwd=work)
                            for repo in (plain, cipher):
                                git(repo, 'symbolic-ref', 'HEAD', 'refs/heads/main')
                                git(repo, 'config', 'user.name', IDENTITY)
                                git(repo, 'config', 'user.email', 'benchmark@example.invalid')
                                git(repo, 'config', 'commit.gpgsign', 'false')
                                git(repo, 'config', 'core.autocrlf', 'false')
                                git(repo, 'config', 'gc.auto', '0')
                            run(['git', 'init', '--bare', '--initial-branch=main', remote], cwd=work, env=env)
                            git(cipher, 'remote', 'add', 'origin', remote.as_uri())
                            sg('adduser', cipher, '--owner-key', sign_priv,
                               '--share-name', IDENTITY, '--enc-pub', enc_pub,
                               '--sig-pub', sign_pub, '--sym-key', sym)
                            previous = None
                            for index, (operation, expected) in enumerate(dataset_versions(kib, kind)):
                                (plain / filename).write_bytes(expected)
                                add_args = ['add'] + ([f'--{method}'] if index == 0 else [])
                                _, add_ms = sg(*add_args, plain, cipher, sym)
                                _, commit_ms = sg('commit', plain, cipher, operation, sign_priv)
                                repo = Repo(cipher)
                                commit = repo.head.commit
                                if previous is not None and (not commit.parents or commit.parents[0].hexsha != previous):
                                    raise RuntimeError('Unexpected encrypted commit ancestry.')
                                if index == 0 and commit.parents:
                                    raise RuntimeError('Initial commit unexpectedly has a parent.')
                                # Do not decrypt unauthenticated data. All experiments have one trusted writer.
                                t = perf_counter()
                                signature_ok = verify_publickey(owner_key, commit) and verify_commit(commit, owner_bytes)
                                verify_ms = (perf_counter() - t) * 1000
                                if not signature_ok:
                                    raise RuntimeError('Benchmark commit signature verification failed.')
                                diff = get_git_diff_name(repo, commit.hexsha)
                                if filename not in diff['added_files'] + diff['modified_files']:
                                    raise RuntimeError(f'Dataset omitted from encrypted commit: {method}/{operation}')
                                key_bytes = sym.read_bytes()
                                t = perf_counter()
                                decryptors[method](decoded, diff, commit, key_bytes)
                                decrypt_ms = (perf_counter() - t) * 1000
                                recovered = decoded / filename
                                direct_ok = recovered.is_file() and recovered.read_bytes() == expected
                                ciphertext_bytes = len((commit.tree / filename).data_stream.read())
                                history_bytes = pack_size(cipher, head=commit.hexsha)
                                update_bytes = pack_size(cipher, previous, commit.hexsha)
                                _, push_ms = git(cipher, 'push', 'origin', 'main')
                                # Fresh clone verifies the full history and recovers the AES key using ECC.
                                clone_cipher = work / f'clone_cipher_{index}'
                                clone_plain = work / f'clone_plain_{index}'
                                clone_key = work / f'clone_key_{index}.bin'
                                _, clone_ms = sg('clone', '--owner-pub', sign_pub,
                                                 '--sym_key_out', clone_key, remote.as_uri(),
                                                 clone_cipher, clone_plain, IDENTITY, IDENTITY, enc_priv)
                                clone_file = clone_plain / filename
                                clone_ok = clone_file.is_file() and clone_file.read_bytes() == expected
                                key_ok = clone_key.is_file() and clone_key.read_bytes() == key_bytes
                                ok = direct_ok and clone_ok
                                row = dict(zip(FIELDS, (kind, kib, trial, method, operation, len(expected),
                                    round(add_ms, 6), round(commit_ms, 6), round(verify_ms, 6),
                                    round(decrypt_ms, 6), ciphertext_bytes, history_bytes, update_bytes,
                                    round(push_ms, 6), round(clone_ms, 6),
                                    'PASS' if ok else 'FAIL', 'PASS' if key_ok else 'FAIL')))
                                writer.writerow(row)
                                out.flush()
                                print(f'{kind} {kib} KiB | trial {trial} | {method:5} | {operation:16} | '
                                      f'add {add_ms:.2f} ms | decrypt {decrypt_ms:.2f} ms | '
                                      f'pack {update_bytes} B | {row["correctness"]}/{row["key_recovery"]}', flush=True)
                                if not ok or not key_ok:
                                    raise RuntimeError('Recovery mismatch; stopped rather than collecting invalid results.')
                                previous = commit.hexsha
    print(f'Finished. CSV saved to {csv_path}', flush=True)


if __name__ == '__main__':
    main()
