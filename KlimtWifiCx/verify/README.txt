SPDX-License-Identifier: MS-PL
Copyright (c) 2026 Ko_KO_CHICKEN

Runs the driver core (kw6653_v0_2_35.c) on a PC against a simulated MT6653 and access point.
Not needed to build the driver. Linux or WSL with gcc, in this folder:

  gcc -O1 -g -fsanitize=address,undefined -w -I. -o sim2 sim2_main.c
  ./sim2 kwh2.bin normal
  ./sim2 kwh2.bin 5gmbmc

The second argument is the scenario; sim2_main.c has them all (search for S (").
kwh2.bin is a hand-over block in the format the UEFI writes (version 2), kwh.bin the older version 1.
Version 1 only knows the scenarios normal, nogrant and open5.
"tx0stuck" is a leftover name from an old version and reports FAIL; it is not a real scenario any more.
