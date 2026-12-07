"""Generate publication-ready plots from a SecureGit benchmark CSV.
Save in scripts/plot_results.py and run from CompSecFinalProj.
"""
import argparse
from pathlib import Path
import sys

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter
import numpy as np
import pandas as pd

METHODS = ['line', 'char', 'whole']
LABELS = {'line': 'SGitLine', 'char': 'SGitChar', 'whole': 'Whole-file'}
OPERATIONS = ['initial', 'one_character', 'one_line', 'insert_10_lines', 'delete_10_lines']
OP_LABELS = ['Initial', 'One character', 'One line', 'Insert 10 lines', 'Delete 10 lines']
STYLES = {
    'line': dict(color='#1f77b4', marker='o', linestyle='-', markersize=5, zorder=2),
    'char': dict(color='#ff7f0e', marker='s', linestyle='--', markersize=8, markerfacecolor='none', zorder=3),
    'whole': dict(color='#2ca02c', marker='^', linestyle=':', markersize=5, markerfacecolor='none', zorder=4),
}
KEYS = ['dataset', 'initial_kib', 'trial', 'method', 'operation']
METRICS = {
    'add_ms': ('Encryption and staging time', 'Time (ms)'),
    'decrypt_ms': ('Decryption and reconstruction time', 'Time (ms)'),
    'sign_commit_ms': ('Signing and commit time', 'Time (ms)'),
    'verify_ms': ('Signature verification time', 'Time (ms)'),
    'ciphertext_bytes': ('Current encrypted file size', 'Size (KiB)'),
    'packed_history_bytes': ('Packed repository history growth', 'Size (KiB)'),
    'update_pack_bytes': ('Incremental Git transfer payload', 'Size (KiB)'),
    'local_push_ms': ('Local Git push time', 'Time (ms)'),
    'verified_clone_ms': ('Full verified clone and recovery time', 'Time (ms)'),
}


def load_data(path):
    df = pd.read_csv(path)
    required = set(KEYS + list(METRICS) + ['correctness', 'key_recovery'])
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f'Missing CSV columns: {sorted(missing)}')
    if df.empty:
        raise ValueError('CSV contains no measurements.')
    if df[KEYS].isna().any().any() or df.duplicated(KEYS).any():
        raise ValueError('Missing or duplicate experiment identifiers.')
    if not (df['correctness'].eq('PASS') & df['key_recovery'].eq('PASS')).all():
        raise ValueError('CSV contains failed recovery tests. Resolve these before plotting performance.')
    if not set(df['method']).issubset(METHODS) or not set(df['operation']).issubset(OPERATIONS):
        raise ValueError('Unrecognized encryption method or operation.')
    for col in ['initial_kib', 'trial', *METRICS]:
        df[col] = pd.to_numeric(df[col], errors='raise')
        if not np.isfinite(df[col]).all() or (df[col] < 0).any():
            raise ValueError(f'Invalid measurement: {col}')
    expected = {(m, op) for m in METHODS for op in OPERATIONS}
    for key, trial in df.groupby(['dataset', 'initial_kib', 'trial']):
        if set(zip(trial['method'], trial['operation'])) != expected:
            raise ValueError(f'Incomplete trial {key}; use a completed benchmark CSV.')
    return df


def stat_table(df):
    grouped = df.groupby(['dataset', 'initial_kib', 'operation', 'method'], sort=False)
    return grouped[list(METRICS)].agg(['count', 'mean', 'median', 'std',
        lambda x: x.quantile(.25), lambda x: x.quantile(.75)]).rename(
        columns={'<lambda_0>': 'q1', '<lambda_1>': 'q3'}, level=1)


def stats(df, metric, group, order):
    values = df.groupby(group)[metric]
    median = values.median().reindex(order).to_numpy(dtype=float)
    q1 = values.quantile(.25).reindex(order).to_numpy(dtype=float)
    q3 = values.quantile(.75).reindex(order).to_numpy(dtype=float)
    return median, np.vstack([median-q1, q3-median])


def finish(fig, ax, title, ylabel, note, path, *, log_y=False):
    ax.set_title(title, pad=12, fontweight='bold')
    ax.set_ylabel(ylabel)
    if log_y:
        ax.set_yscale('log')
        ax.set_ylabel(ylabel + ' — log scale')
    else:
        ax.set_ylim(bottom=0)
    if ylabel.startswith('Size'):
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f'{v:,.4f}'.rstrip('0').rstrip('.')))
    ax.grid(axis='y', alpha=.23, which='major')
    ax.set_axisbelow(True)
    ax.spines[['top', 'right']].set_visible(False)
    handles, labels = ax.get_legend_handles_labels()
    fig.legend(handles, labels, loc='lower center',
               bbox_to_anchor=(.5, .065), ncol=3, frameon=False)
    fig.tight_layout(rect=(0, .15, 1, 1))
    fig.text(.5, .025, note, ha='center', fontsize=9)
    fig.savefig(path, dpi=300, bbox_inches='tight', facecolor='white')
    plt.close(fig)


def operation_plots(df, output):
    for (dataset, size), subset in df.groupby(['dataset', 'initial_kib']):
        n = subset['trial'].nunique()
        note = f'{n} trial(s) per method; median and interquartile range' if n > 1 else 'Single trial per method; preliminary measurements (no variability estimate)'
        x = np.arange(len(OPERATIONS))
        directory = output / f'{dataset}_{size:g}KiB'
        directory.mkdir(parents=True, exist_ok=True)
        for metric, (title, ylabel) in METRICS.items():
            for log_y in ([False, True] if metric == 'update_pack_bytes' else [False]):
                fig, ax = plt.subplots(figsize=(9, 5))
                lower = []
                for i, method in enumerate(METHODS):
                    data = subset[subset['method'] == method]
                    med, err = stats(data, metric, 'operation', OPERATIONS)
                    if metric.endswith('_bytes'):
                        med, err = med / 1024, err / 1024
                    lower.extend(med - (err[0] if n > 1 else 0))
                    if metric == 'packed_history_bytes':
                        ax.errorbar(x, med, yerr=err if n > 1 else None,
                                    linewidth=2, capsize=3, label=LABELS[method], **STYLES[method])
                    else:
                        ax.bar(x+(i-1)*.25, med, width=.24, label=LABELS[method],
                               color=STYLES[method]['color'], yerr=err if n > 1 else None, capsize=3)
                if log_y:
                    if min(lower) <= 0:
                        plt.close(fig)
                        print(f'Skipping logarithmic plot for {dataset} {size:g} KiB: nonpositive value or quartile.')
                        continue
                    ax.set_ylim(bottom=min(lower) / 2)
                ax.set_xticks(x, OP_LABELS, rotation=15, ha='right')
                suffix = '_log' if log_y else ''
                finish(fig, ax, f'{title}\n{dataset.title()} dataset | {size:g} KiB initial size', ylabel, note,
                       directory / f'{metric}{suffix}.png', log_y=log_y)


def scaling_plots(df, output):
    for dataset, subset in df.groupby('dataset'):
        sizes = sorted(subset['initial_kib'].unique())
        if len(sizes) < 2:
            continue
        folder = output / f'{dataset}_scaling'
        folder.mkdir(parents=True, exist_ok=True)
        counts = subset.groupby('initial_kib')['trial'].nunique()
        note = ('Median and interquartile range; trials per size: ' + ', '.join(f'{s:g} KiB: {counts[s]}' for s in sizes)
                if counts.max() > 1 else 'Single trial per size and method; preliminary measurements')
        for operation in ['initial', 'one_character']:
            for metric in ['add_ms', 'decrypt_ms', 'update_pack_bytes']:
                title, ylabel = METRICS[metric]
                for log_y in ([False, True] if metric == 'update_pack_bytes' else [False]):
                    fig, ax = plt.subplots(figsize=(8, 5))
                    lower = []
                    for method in METHODS:
                        data = subset[(subset['method'] == method) & (subset['operation'] == operation)]
                        med, err = stats(data, metric, 'initial_kib', sizes)
                        if metric.endswith('_bytes'):
                            med, err = med / 1024, err / 1024
                        lower.extend(med - (err[0] if counts.max() > 1 else 0))
                        ax.errorbar(sizes, med, yerr=err if counts.max() > 1 else None,
                                    linewidth=2, capsize=3, label=LABELS[method], **STYLES[method])
                    if log_y and min(lower) <= 0:
                        plt.close(fig)
                        print(f'Skipping logarithmic scaling plot for {dataset}/{operation}: nonpositive value or quartile.')
                        continue
                    ax.set_xscale('log', base=2)
                    ax.set_xticks(sizes, [f'{s:g}' for s in sizes])
                    ax.minorticks_off()
                    ax.set_xlabel('Initial plaintext file size (KiB; log scale)')
                    op_label = OP_LABELS[OPERATIONS.index(operation)]
                    suffix = '_log' if log_y else ''
                    finish(fig, ax, f'{title} vs. file size\n{dataset.title()} dataset | {op_label}', ylabel, note,
                           folder / f'{operation}_{metric}{suffix}.png', log_y=log_y)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv', nargs='?', type=Path, help='Benchmark CSV (default: newest results/benchmark_*.csv)')
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    results = root / 'results'
    source = args.csv
    if source is None:
        candidates = list(results.glob('benchmark_*.csv'))
        if not candidates:
            parser.error(f'No benchmark CSV files found in {results}')
        source = max(candidates, key=lambda p: p.stat().st_mtime_ns)
    try:
        df = load_data(source)
    except (ValueError, OSError) as error:
        sys.exit(f'Cannot plot: {error}')
    output = results / 'graphs' / source.stem
    output.mkdir(parents=True, exist_ok=True)
    summary = stat_table(df)
    summary.columns = [f'{metric}_{stat}' for metric, stat in summary.columns]
    summary.reset_index().to_csv(output / 'summary.csv', index=False)
    operation_plots(df, output)
    scaling_plots(df, output)
    print(f'Read {len(df)} measurements from {source}')
    print(f'Graphs and summary saved in {output}')


if __name__ == '__main__':
    main()
