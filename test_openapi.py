#!/usr/bin/env python3
"""Test OpenAPI schema generation."""
import sys
sys.path.insert(0, 'packages/ledger-kernel/src')

from ussd_ledger.main import create_app
import json

print("Creating app...")
app = create_app()

print("Generating OpenAPI schema...")
try:
    schema = app.openapi()
    print("✅ OpenAPI schema generated successfully!")
    print(f"   Title: {schema.get('info', {}).get('title')}")
    print(f"   Version: {schema.get('info', {}).get('version')}")
    print(f"   Paths: {len(schema.get('paths', {}))}")
    print("\nAvailable paths:")
    for path in sorted(schema.get('paths', {}).keys()):
        print(f"  {path}")
    sys.exit(0)
except Exception as e:
    print(f"❌ Error generating OpenAPI schema: {e}")
    import traceback
    traceback.print_exc()
    sys.exit(1)
