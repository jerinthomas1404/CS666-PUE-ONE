# PUE-One: updatable encryption

Course project for UMass CS666 (cryptography). We study PUE-One, an updatable encryption scheme from:

> A. Weninger, E. Andreeva. *PUE Schemes: Efficient Updatable Encryption With Robust Security From Symmetric Primitives.* ASIA CCS 2026.

Updatable encryption lets a server move stored files to a new key using a short token, without being able to read them.

## Files

- `PUE Report.pdf`: our written report
- `pue_demo.py`: a small Python version of the paper's two schemes, PUE-One and PUE-List
- `PUE Boards.excalidraw`: 11 boards explaining the problem, the security games, the scheme and the proofs

## Run the demo

```
pip install cryptography
python3 pue_demo.py
```

It shows that:

1. both schemes still decrypt correctly after 50 updates
2. without the hash in the header, an attacker can forge a ciphertext, while PUE-One rejects the same attack
3. one leaked update token reveals the original encrypted body in PUE-One
4. decryption time stays flat for PUE-One and grows with each update for PUE-List

## View the boards

Download `PUE Boards.excalidraw` and open it at [excalidraw.com](https://excalidraw.com).

## Notes

This code is for teaching only. Do not use it to protect real data.

The schemes, theorems and attacks are from the paper, and we claim no new results. We used an AI assistant to write the demo and draft the boards.
