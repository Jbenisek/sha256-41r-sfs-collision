# A semi-free-start collision for 41-round SHA-256

Trail (schedule differences): non-zero on 15 expanded words W[4..17], W[26] and W[41] onward; zero on W[0..3], W[18..25] and W[27..40].

Jeremy Benisek (CyberAxe), Dariia Porechna, _geeknik_, zooko, Frosty40, privacymage, Plemonade, lamb.
Draft 2, 19 December 2026. Paper: `paper.pdf` (source `paper.tex`).

Two different 512-bit blocks and one common 256-bit chaining value that give the same output of the
SHA-256 compression function reduced to its first 41 rounds (unmodified FIPS 180-4 round function,
message schedule, constants and feed-forward). The pair collides at every round count from 27 through 41 (equal states after round 27, zero schedule difference on W[27..40]) and does not
collide at 42. This is a result on the round-reduced compression function with a freely chosen chaining
value; it says nothing about full SHA-256. Previous published marks: 39 steps (Li et al., EUROCRYPT 2024,
ePrint 2024/349) and 40 rounds (AIMind, 16 December 2026).

## Verify (Python 3 standard library only)

```
python verify_sfs.py witnesses/witness_41r.json
```

The verifier derives the constants from the primes, checks itself against `hashlib` on `"abc"` and the
empty message, then runs the rounds on both blocks and prints `PASS`.

## Witness

```
rounds  41
CV      a08454273c3f373de9ff29bfc6f9009216317adcae51506ee40000126de0db77
M1      0de7d18d039780f56e7d461a488f57103386bd4418913cfd377ef351fa08c8998d952e023da457d97a3baa4c9dee4f7ccf44f2b27313181d10a9763cf23902ca
M2      0de7d18d039780f56e7d461a488f5710bb25b907fbb0308068ee981e20e1ccfa5c5922d47b4257a57f3ba26c8cee6f7c4f44f2b28eef077fae145d045bf961bf
output  7e329c32621ac7a0b6e5260a4ca33a3643d03847a2e39b76e787b53a8fd81407   (both blocks)
```

## Files

- `paper.pdf`, `paper.tex`: the note.
- `verify_sfs.py`: one-command verifier.
- `witnesses/witness_41r.json`: the 41-round pair.
- `witnesses/witness_40r_ours.json`: a 40-round validation pair (shares the last 32 bytes, message words 8..15, of both blocks verbatim with the published AIMind pair; disclosed in the paper, not an independent result).
- `witnesses/witness_40r_aimind_third_party.json`: the published AIMind 40-round pair, for re-verification only.
- `authors_original/verify_41r_sfs_standalone.py`: the finder's own standalone verifier.
- `SHA256SUMS`: hashes of every file here (`sha256sum -c SHA256SUMS`).
