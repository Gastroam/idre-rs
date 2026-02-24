import requests
import json
import time
import sys

def colored(text, color):
    colors = {
        "green": "\033[92m",
        "red": "\033[91m",
        "yellow": "\033[93m",
        "blue": "\033[94m",
        "reset": "\033[0m"
    }
    return f"{colors.get(color, '')}{text}{colors['reset']}"

print(colored("Running IDRE V2 Interoperability Test Suite", "blue"))
print("===========================================")

nodes = {
    "Python": "http://127.0.0.1:9400",
    "Rust": "http://127.0.0.1:9500"
}

passed = 0
failed = 0

for name, base_url in nodes.items():
    print(f"\nTargeting {name} Node at {base_url}...")
    
    # Test 1: Health
    try:
        r = requests.get(f"{base_url}/health", timeout=2)
        if r.status_code == 200:
            print(colored(f"  [+] {name} /health: PASS", "green"))
            passed += 1
        else:
            print(colored(f"  [-] {name} /health: FAIL '{r.text}'", "red"))
            failed += 1
    except Exception as e:
        print(colored(f"  [-] {name} /health: ERROR {e}", "red"))
        failed += 1

    # Test 2: Hello
    try:
        r = requests.post(f"{base_url}/hive/v12/hello", json={}, timeout=2)
        if r.status_code == 200:
            data = r.json()
            print(colored(f"  [+] {name} /hello: PASS (Node ID: {data.get('node_id')}, Version: {data.get('version')})", "green"))
            passed += 1
        else:
            print(colored(f"  [-] {name} /hello: FAIL '{r.text}'", "red"))
            failed += 1
    except Exception as e:
        print(colored(f"  [-] {name} /hello: ERROR {e}", "red"))
        failed += 1

    # Test 3: Challenge Generation
    try:
        payload = {"peer_id": "TEST_CROSS_NODE"}
        r = requests.post(f"{base_url}/hive/v12/challenge", json=payload, timeout=2)
        if r.status_code == 200:
            data = r.json()
            print(colored(f"  [+] {name} /challenge: PASS (Challenge: {data.get('challenge')})", "green"))
            passed += 1
        else:
            print(colored(f"  [-] {name} /challenge: FAIL '{r.text}'", "red"))
            failed += 1
    except Exception as e:
        print(colored(f"  [-] {name} /challenge: ERROR {e}", "red"))
        failed += 1

print("\n===========================================")
if failed == 0:
    print(colored(f"SUCCESS: All {passed} cross-node tests passed! Rust & Python nodes are interoperable.", "green"))
    sys.exit(0)
else:
    print(colored(f"FAILED: {failed} tests failed.", "red"))
    sys.exit(1)
