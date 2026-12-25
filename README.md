![](../../workflows/gds/badge.svg) ![](../../workflows/docs/badge.svg) ![](../../workflows/test/badge.svg) ![](../../workflows/fpga/badge.svg)

# Tiny ASCON

A small hardware accelerator for [Ascon](https://ascon.isec.tugraz.at/) authenticated encryption (Ascon-AEAD128), laid out as a Tiny Tapeout project. **Work in progress.**

Authors: Kwashie Andoh and James Ashie Kotey.

## What is in this repository

- `src/ascon_permutation.v`: the Ascon permutation
- `src/ascon_core.v`: the datapath around it
- `src/ascon_top.v`: the control state machine for encryption and decryption with a 128-bit key
- `src/ascon_wrap.v`: a byte-at-a-time wrapper so the core fits Tiny Tapeout's pins
- `src/project.v`: the Tiny Tapeout top level
- `test/`: [cocotb](https://www.cocotb.org/) tests, including the Ascon-AEAD128 known-answer test vectors

## Running the tests

```sh
cd test
make -B
```

## Built with Tiny Tapeout

[Tiny Tapeout](https://tinytapeout.com) is an educational project that makes it easier and cheaper to get digital and analog designs manufactured on a real chip. This repository follows its project template: the GitHub Actions here build the layout (`gds`), the documentation (`docs`) and run the tests (`test`).

---

Part of **[SHaRC](https://sheffield-chip-design-team.github.io/SHaRC/)**, the University of Sheffield's student-led chip design group.
