"""Measurement arithmetic; failures remain visible and are never zero-speed samples."""
import statistics


def mbps(byte_count, seconds):
    if byte_count < 0 or seconds <= 0:
        raise ValueError('Positive duration and nonnegative payload size required')
    return byte_count * 8 / seconds / 1_000_000


def aggregate(rows):
    successful = [r['mbps'] for r in rows if r.get('ok')]
    # Include an intention-to-treat median (failures treated as 0) alongside survivor-only stats
    # so high-failure protocols cannot outrank reliable ones purely via survivor bias.
    itt = [r['mbps'] if r.get('ok') else 0.0 for r in rows]
    return {'attempts': len(rows), 'successes': len(successful),
            'failures': len(rows) - len(successful),
            'success_rate': (len(successful) / len(rows)) if rows else 0.0,
            'all_passed': bool(rows) and len(rows) == len(successful),
            'median_mbps': statistics.median(successful) if successful else None,
            'itt_median_mbps': statistics.median(itt) if itt else None,
            'min_mbps': min(successful) if successful else None,
            'max_mbps': max(successful) if successful else None}
