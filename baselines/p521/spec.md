# P-521 specification parameters (pinned baseline)

Source: NIST SP 800-186 (February 2023), Section 3.2.1.5. Parameters below are hex integers.

E: y^2 = x^3 + a*x + b over F_p with a = -3 (mod p).

- p = 0x1ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
- a = -3 (mod p)
- b = 0x51953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00
- n = 0x1fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409
- h = 1
- Gx = 0xc6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66
- Gy = 0x11839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650
- Seed = D09E8800291CB85396CC6717393284AAA0DA64BA

Domain parameters correspond to SEC 2 `secp521r1`, OID 1.3.132.0.35, TLS named curve `0x0019`.
