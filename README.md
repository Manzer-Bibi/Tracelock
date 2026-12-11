# TRACELOCK

Digital Security Investigation Simulator, written in 8086 assembly for emu8086.

The player acts as a digital-security investigator. Pick one of three fictional
incidents, review its 10 log records, flag key evidence, sort the timeline,
run the case's rule check, answer three questions and receive a score out of
100 with a final report. A session top-5 leaderboard ranks the results.

## Cases
1. NEXUS Breach: unauthorized access (camera offline, door opened, failed login)
2. The Missing Archive: backup interrupted, counts and checksums differ
3. Silent Control: power fluctuation, signed sensor readings, alarm and camera failure

All data is fictional and stored in the program. Findings are rule-based
indications, not proof.

## Controls
N next, P previous, F flag evidence, S sort by time, A analyze,
B back to cases, Q menu.

## Run
Open `src/tracelock.asm` in emu8086, press Emulate, then Run.
Set the emulator step delay to 0 for best speed.

## Course requirements covered
R1 direct video memory (B800h), R2 addressing modes, R3 signed and unsigned
jumps, R4 loops and JMP, R5 bubble sort (timeline and leaderboard),
R6 stack-parameter procedures, R7 ASCII conversion, R8 memory map.

## Team
Group ____: member names and GitHub usernames in `docs/TEAM.md`.
