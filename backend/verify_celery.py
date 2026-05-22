#!/usr/bin/env python
"""Verification script to confirm Celery app loads tasks correctly."""

import sys
import os

# Set PYTHONPATH to current directory
sys.path.insert(0, os.getcwd())

try:
    from workers.celery_app import celery_app
    from workers import scans, intel_tasks

    # Get all registered tasks
    tasks = sorted(list(celery_app.tasks.keys()))

    # Filter to show only our custom tasks (exclude celery built-ins)
    custom_tasks = [t for t in tasks if t.startswith('workers.')]

    print("=" * 60)
    print("CELERY VERIFICATION SUCCESS")
    print("=" * 60)
    print(f"\nTotal tasks registered: {len(tasks)}")
    print(f"Custom worker tasks: {len(custom_tasks)}")
    print("\nWorker tasks:")
    for task in sorted(custom_tasks):
        print(f"  - {task}")

    print("\n" + "=" * 60)
    print("Expected tasks (7):")
    print("  - workers.scans.run_vuln_scan")
    print("  - workers.scans.run_sca_scan")
    print("  - workers.scans.run_ssl_check")
    print("  - workers.scans.check_scan_schedule")
    print("  - workers.scans.run_daily_sca")
    print("  - workers.intel_tasks.fetch_intel_feeds")
    print("  - workers.intel_tasks.send_notifications")
    print("  - workers.intel_tasks.purge_expired_sessions")
    print("=" * 60)

    # Verify all expected tasks are present
    expected_tasks = [
        'workers.scans.run_vuln_scan',
        'workers.scans.run_sca_scan',
        'workers.scans.run_ssl_check',
        'workers.scans.check_scan_schedule',
        'workers.scans.run_daily_sca',
        'workers.intel_tasks.fetch_intel_feeds',
        'workers.intel_tasks.send_notifications',
        'workers.intel_tasks.purge_expired_sessions',
    ]

    missing = [t for t in expected_tasks if t not in custom_tasks]
    if missing:
        print(f"\nWARNING: Missing tasks: {missing}")
        sys.exit(1)
    else:
        print("\nAll expected tasks are registered!")
        sys.exit(0)

except Exception as e:
    print(f"ERROR: {e}", file=sys.stderr)
    import traceback
    traceback.print_exc()
    sys.exit(1)
