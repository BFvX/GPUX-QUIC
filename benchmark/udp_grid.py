"""One paired UDP round on five dedicated SOCKS ports. No SSH, client launch or profile edits."""
import argparse
import ipaddress
import json
from pathlib import Path
import sys

from samples import echo


LABELS = ('stock', 'pick-stock', 'early', 'pick-early', 'hy')


def parameters(ports, seconds, address, line):
    if len(set(ports)) != len(LABELS) or len(ports) != len(LABELS):
        raise ValueError('Use one distinct local SOCKS port per condition')
    if not all(1 <= port <= 65535 for port in ports) or not 3 <= seconds <= 120:
        raise ValueError('Check local port ranges and duration')
    try:
        cfg = json.loads(line)
        key = bytes.fromhex(cfg['key'])
        target = int(cfg['port'])
        if len(key) != 24 or not 1 <= target <= 65535:
            raise ValueError()
    except (ValueError, TypeError, KeyError, OverflowError):
        raise ValueError('Invalid reflect.py fixture on stdin') from None
    return dict(zip(LABELS, ports)), (str(ipaddress.IPv4Address(address)), target, key)


def summarize(result):
    summary = {}
    fields = ('n', 'received', 'missing', 'missing_pct', 'p50', 'p95', 'p99', 'duplicates', 'bad')
    for label in LABELS:
        row = result['metrics']['udp'][label]
        if row['bad'] or row['duplicates'] or row['received'] + row['missing'] != row['n']:
            raise ValueError('Invalid replies in ' + label)
        summary[label] = {k: row[k] for k in fields}
    return dict(metrics=summary, skew_p99_ms=result['skew_p99_ms']['udp'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ports', nargs=5, type=int, required=True,
                        metavar=('SINGLE3500', 'PICK3500', 'SINGLE750', 'PICK750', 'HY2'))
    parser.add_argument('--echo', required=True, help='IPv4 of your authenticated reflect.py instance')
    parser.add_argument('--seconds', type=int, default=24)
    parser.add_argument('--output', type=Path, required=True, help='New JSON file in an existing folder')
    opt = parser.parse_args()
    if opt.output.exists() or not opt.output.parent.is_dir():
        parser.error('Choose a new file in an existing directory')
    try:
        ports, peer = parameters(opt.ports, opt.seconds, opt.echo, sys.stdin.readline())
    except ValueError as e:
        parser.error(str(e))
    result = summarize(echo(ports, peer, opt.seconds, ('udp',)))
    with opt.output.open('x', encoding='utf8') as out:
        json.dump(result, out, indent=2)
        out.write('\n')


if __name__ == '__main__':
    main()
