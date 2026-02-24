# IDRE V2: Rust Standalone Node (`idre-rs`)

This repository contains the production-grade Rust implementation of the Integer-Dependent Receiver Encoding (IDRE) protocol. 

It serves as the V2 evolution of the original [Python Proof-of-Concept](../README.md), hardened for deployment in adversarial, cross-architecture, and embedded environments.

## Why Rust? (Key Changes from the Python PoC)

The initial Python prototype successfully validated the mathematical and cryptographic soundness of the IDRE protocol (Zero-Transmission Privacy via geometric field folding). However, migrating to Rust was strictly necessary to address fundamental operational and implementation-level vulnerabilities inherent to interpreted languages:

### 1. Strict Integer Geometry (Eliminating Float Non-Determinism)
The Python PoC relied on continuous floating-point mathematics (`np.float64`, `np.cos`, `np.sin`) to evaluate the continuous IDRE vector field. 
* **The Problem:** Floating-point operations diverge infinitesimally across different CPU architectures (e.g., x86 vs. ARM) and compiler optimizations. This divergence would occasionally cause the geometric thresholding to flip a single bit differently depending on the host OS, leading to unrecoverable MAC mismatches and rejected handshakes.
* **The Rust Solution ([`src/physics/`](src/physics/)):** The `idre-rs` implementation completely abandons trigonometry and floating-point math. The continuous field scan was replaced with **Strict Integer Geometry**. Field folding, basis vectors, and thresholding now execute using exact discrete `int64` matrix dot products. This guarantees 100% bit-for-bit deterministic Fingerprint derivation across any CPU architecture.

### 2. Side-Channel Resistance
* **The Problem:** Python's garbage collector and dynamic typing introduce uncontrollable timing jitter, exposing the protocol to timing side-channel attacks. Python is fundamentally incapable of guaranteeing constant-time execution.
* **The Rust Solution ([`src/crypto/`](src/crypto/)):** The Rust cryptographic primitives are implemented with strict low-level control. Memory is managed deterministically without a GC, and critical cryptographic pathways are engineered to resist timing analysis.

### 3. Highly Concurrent Networking
* **The Problem:** Python's Global Interpreter Lock (GIL) and basic `asyncio` UDP handlers struggled to properly multiplex heavy cryptography over concurrent streams without stalling the event loop.
* **The Rust Solution ([`src/net/server.rs`](src/net/server.rs)):** `idre-rs` employs a multi-threaded asynchronous reactor using `tokio` and `axum`. The node can theoretically multiplex thousands of concurrent IDRE handshakes, rate-limit aggressively, and process payloads using lock-free concurrency.

### 4. Standalone Deployment
* **The Problem:** Deploying the Python PoC required packaging the entire Python VM, `numpy`, and managing environment dependencies.
* **The Rust Solution:** `idre-rs` compiles to a single, statically linked binary. It can be deployed on embedded systems, air-gapped hardware, or lightweight containers without external dependencies. 

## Repository Structure

* `src/crypto/`: Cryptographic primitives, Stream Cipher, HMAC, Key Derivation.
* `src/physics/`: Strict Integer Geometry, Deterministic Fingerprint scanning, Field Folding.
* `src/envelope/`: Ouroboros framing, Epoch Anchors, Constant-Size payload padding.
* `src/node/`: Core IDRE State Machine, Session tracking, Handshake logic.
* `src/net/`: `tokio` asynchronous UDP server and API gateway.
* `src/topology/`: Routing, Ghost Topology derivation.
* `src/transports/`: Physical layer handlers (e.g., Acoustic modem via `silence.rs`).

## Getting Started

To run the standalone node locally:

```bash
cargo run --bin idre-rs
```

To build a release binary:

```bash
cargo build --release
```
