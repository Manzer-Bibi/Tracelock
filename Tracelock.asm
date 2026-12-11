; ==========================================================
;  TRACELOCK - Digital Security Investigation Simulator
;  FINAL VERSION : menus, case selection, briefings, dataset,
;                evidence inspector, flagging, timeline sort,
;                case rule checks, investigator questions, scoring,
;                final report and top-5 leaderboard (press A in the inspector)
;  Platform: 8086 / emu8086      Group: ______
;
;  Records of the 3 cases sit in ONE set of parallel arrays:
;    case 1 (NEXUS)   = records 0..9
;    case 2 (ARCHIVE) = records 10..19
;    case 3 (CONTROL) = records 20..29
;  caseBase (0, 10 or 20) selects the active case, so every
;  shared routine is written once.
;
;  v2: ClearScreen now uses one BIOS call (INT 10h, AH=06h)
;      instead of 2000 emulated iterations of rep stosw.
; ==========================================================

; ---------- screen helper macros (all use AX as scratch) ----------
PSTR MACRO r, c, s              ; print string label s at row r, col c
    mov ax, r
    push ax
    mov ax, c
    push ax
    mov ax, offset s
    push ax
    call PrintStr
ENDM

PSTRD MACRO r, c                ; DX = string offset
    mov ax, r
    push ax
    mov ax, c
    push ax
    push dx
    call PrintStr
ENDM

PNUMD MACRO r, c                ; DX = unsigned value
    mov ax, r
    push ax
    mov ax, c
    push ax
    push dx
    call PrintNumber
ENDM

PSIGND MACRO r, c               ; DX = signed value
    mov ax, r
    push ax
    mov ax, c
    push ax
    push dx
    call PrintSigned
ENDM

aWhite  equ 0Fh
aGrey   equ 07h
aCyan   equ 0Bh
aYellow equ 0Eh
aGreen  equ 0Ah
aRed    equ 0Ch
aTitle  equ 1Fh         ; white on blue
aBar    equ 70h         ; black on grey
aAlert  equ 4Fh         ; white on red
aOk     equ 2Fh         ; white on green

WIN    equ 10           ; max gap (time units) between two linked events
INCW   equ 20           ; incident window after a reference event
SENTHR equ 10           ; sensor delta threshold (+10 / -10)

COLOR MACRO a                   ; set the colour used by the Print routines
    mov attr, a
ENDM

BOX MACRO r, c, hh, ww          ; double-line box, top-left at row r, col c
    mov ax, r
    push ax
    mov ax, c
    push ax
    mov ax, hh
    push ax
    mov ax, ww
    push ax
    call DrawBox
ENDM

BAR MACRO r, c, ww              ; filled colour bar
    mov ax, r
    push ax
    mov ax, c
    push ax
    mov ax, ww
    push ax
    call DrawBar
ENDM

.model small
.stack 100h

.data
; ---------- runtime state (R2: direct addressing) ----------
attr        db 0Fh          ; current text colour (used by all Print routines)
state       db 0            ; 0 menu,1 cases,2 brief,3 viewer,4 help,5 top,6 exit
curCase     db 0            ; 0..2
caseBase    db 0            ; 0,10,20
cursor      db 0            ; position 0..9 inside eventOrder
sortedFlag  db 0            ; 0 original order, 1 sorted by time
recIdx      db 0            ; absolute record index of the shown record
eventOrder  db 10 dup(0)    ; indexes into the case; this array is sorted
flagged     db 30 dup(0)    ; evidence flag per record
topScores   dw 5 dup(0)     ; session leaderboard (sorted by SortScores)

; ---------- dataset: 30 records in storage (unsorted) order ----------
;            --- case 1: NEXUS BREACH ---   (HHMM-style times)
times  dw 118,100,125,114,130,112,120,115,135,108
       dw 221,200,235,210,230,205,226,215,212,240
       dw 326,300,342,321,315,332,324,336,318,345
etype  db 4,0,6,2,7,1,5,3,9,8
       db 14,10,17,12,16,11,15,13,18,19
       db 24,20,26,22,21,1,23,25,27,28
loc    db 3,0,1,2,0,1,4,3,2,0
       db 5,5,5,5,5,5,5,5,5,5
       db 7,6,7,7,8,6,7,8,7,6
flag   db 0,1,2,0,2,2,2,2,1,0        ; case1: authorization 0 no,1 yes,2 n/a
       db 0,2,0,2,2,2,2,2,1,2        ; case2: backup 0 failed,1 done,2 n/a
       db 0,1,1,1,1,0,1,0,1,1        ; case3: alarm 0 failed,1 active
sev    db 5,1,1,4,1,3,5,2,1,2
       db 4,1,4,1,5,1,5,1,1,3
       db 5,1,1,3,3,4,3,2,2,1
; valA / valB: case1 unused; case2 source/backup count or checksum;
;              case3 valA = SIGNED sensor delta, valB = power state
valA   dw 0,0,0,0,0,0,0,0,0,0
       dw 120,120,120,120,0A120h,120,120,120,120,120
       dw 0,2,2,18,-12,0,-15,1,9,1
valB   dw 0,0,0,0,0,0,0,0,0,0
       dw 116,120,116,120,0A11Ch,120,116,120,120,116
       dw 1,0,2,1,1,1,1,2,1,2

; ---------- text tables (strings end with $) ----------
ev0  db 'VALID_BADGE$'
ev1  db 'CAMERA_OFFLINE$'
ev2  db 'DOOR_OPEN$'
ev3  db 'FAILED_LOGIN$'
ev4  db 'ACCESS_ATTEMPT$'
ev5  db 'ALARM_DISABLED$'
ev6  db 'CAMERA_RESTORED$'
ev7  db 'GUARD_PATROL$'
ev8  db 'BADGE_DENIED$'
ev9  db 'DOOR_CLOSED$'
ev10 db 'ADMIN_LOGIN$'
ev11 db 'ARCHIVE_OPEN$'
ev12 db 'EXPORT_START$'
ev13 db 'BACKUP_START$'
ev14 db 'BACKUP_INTRPT$'
ev15 db 'COUNT_MISMATCH$'
ev16 db 'CHECKSUM_DIFF$'
ev17 db 'RETRY_FAILED$'
ev18 db 'EXPORT_DONE$'
ev19 db 'VERIFY_RUN$'
ev20 db 'SYSTEM_NORMAL$'
ev21 db 'POWER_FLUCT$'
ev22 db 'SENSOR_ABNORM$'
ev23 db 'PRESSURE_DEV$'
ev24 db 'ALARM_FAILURE$'
ev25 db 'BACKUP_PWR_ON$'
ev26 db 'MONITOR_RESTORE$'
ev27 db 'TEMP_DEV$'
ev28 db 'SENSOR_STABLE$'
evPtr dw offset ev0,offset ev1,offset ev2,offset ev3,offset ev4
      dw offset ev5,offset ev6,offset ev7,offset ev8,offset ev9
      dw offset ev10,offset ev11,offset ev12,offset ev13,offset ev14
      dw offset ev15,offset ev16,offset ev17,offset ev18,offset ev19
      dw offset ev20,offset ev21,offset ev22,offset ev23,offset ev24
      dw offset ev25,offset ev26,offset ev27,offset ev28

lc0 db 'MAIN_GATE$'
lc1 db 'CORRIDOR$'
lc2 db 'LAB_B$'
lc3 db 'SERVER$'
lc4 db 'CONTROL$'
lc5 db 'ARC_02$'
lc6 db 'SEN_02$'
lc7 db 'SEN_03$'
lc8 db 'PLANT$'
locPtr dw offset lc0,offset lc1,offset lc2,offset lc3,offset lc4
       dw offset lc5,offset lc6,offset lc7,offset lc8

fNotValid db 'NOT VALID$'
fValid    db 'VALID$'
fFailed   db 'FAILED$'
fComplete db 'COMPLETE$'
fActive   db 'ACTIVE$'
fNA       db 'N/A$'
flagTxtPtr dw offset fNotValid,offset fValid,offset fNA
           dw offset fFailed,offset fComplete,offset fNA
           dw offset fFailed,offset fActive,offset fNA

lbAuth   db 'AUTHORIZED:$'
lbBackup db 'BACKUP    :$'
lbAlarm  db 'ALARM     :$'
flagLblPtr dw offset lbAuth,offset lbBackup,offset lbAlarm

pw0 db 'NORMAL$'
pw1 db 'LOW$'
pw2 db 'BACKUP$'
pwPtr dw offset pw0,offset pw1,offset pw2

cn0 db 'NEXUS BREACH$'
cn1 db 'THE MISSING ARCHIVE$'
cn2 db 'SILENT CONTROL$'
casePtr dw offset cn0,offset cn1,offset cn2

b0 db 'RESTRICTED-AREA ACTIVITY WAS REPORTED AT THE NEXUS RESEARCH FACILITY.$'
b1 db 'A CAMERA WENT OFFLINE, A DOOR OPENED AND SERVER LOGINS FAILED.$'
b2 db 'GOAL: REBUILD THE TIMELINE AND TEST FOR AN UNAUTHORIZED-ACCESS PATTERN.$'
b3 db 'A FICTIONAL ARCHIVE REPORTS RECORDS THAT NO LONGER MATCH ITS BACKUP.$'
b4 db 'LOGS SHOW AN EXPORT, A BACKUP INTERRUPTION AND COUNT/CHECKSUM DIFFERENCES.$'
b5 db 'GOAL: FIND THE SEQUENCE CONSISTENT WITH AN ARCHIVE-INTEGRITY FAILURE.$'
b6 db 'A FACILITY CONTROL SYSTEM REPORTS POWER TROUBLE AND ODD SENSOR READINGS.$'
b7 db 'ALARMS AND CAMERAS FAILED BEFORE BACKUP POWER SWITCHED ON.$'
b8 db 'GOAL: CHECK WHETHER THE SEQUENCE FITS A POWER-RELATED MONITORING FAILURE.$'
briefPtr dw offset b0,offset b1,offset b2
         dw offset b3,offset b4,offset b5
         dw offset b6,offset b7,offset b8

tTitle  db 'TRACELOCK$'
tSub    db 'DIGITAL SECURITY INVESTIGATION$'
tLine   db '==============================================$'
m1      db '1. START INVESTIGATION$'
m2      db '2. VIEW INSTRUCTIONS$'
m3      db '3. TOP INVESTIGATORS$'
m4      db '4. EXIT SYSTEM$'
mSel    db 'SELECT OPTION:$'

cs1     db '1. NEXUS BREACH$'
cs2     db '2. THE MISSING ARCHIVE$'
cs3     db '3. SILENT CONTROL$'
csHdr   db 'SELECT A CASE$'
csHelp  db 'PRESS 1-3 TO SELECT   B = BACK$'
csNote  db 'EACH CASE HAS 10 FICTIONAL EVENT RECORDS.$'

bfNote  db 'ALL DATA IS FICTIONAL. FINDINGS ARE RULE-BASED INDICATIONS, NOT PROOF.$'
bfKeys  db 'ENTER = BEGIN EVIDENCE REVIEW     B = BACK$'

ins1 db 'HOW TRACELOCK WORKS$'
ins2 db '1. CHOOSE A CASE AND READ THE BRIEFING.$'
ins3 db '2. STEP THROUGH THE EVENT RECORDS WITH N AND P.$'
ins4 db '3. PRESS F TO FLAG A RECORD AS EVIDENCE.$'
ins5 db '4. PRESS S TO SORT THE RECORDS INTO TIME ORDER.$'
ins6 db '5. PRESS A: RULE CHECK, QUESTIONS, THEN YOUR SCORE.$'
ins7 db 'PRESS ANY KEY TO RETURN$'

topHdr  db 'TOP INVESTIGATORS (THIS SESSION)$'
topAny  db 'PRESS ANY KEY TO RETURN$'

lbRecord db 'RECORD    :$'
lbID     db 'EVENT ID  :$'
lbTime   db 'TIME      :$'
lbEvent  db 'EVENT     :$'
lbLoc    db 'LOCATION  :$'
lbSev    db 'SEVERITY  :$'
lbVals   db 'VALUES    :$'
lbDelta  db 'SENSOR DLT:$'
lbPower  db 'POWER     :$'
lbFlag   db 'FLAGGED   :$'
lbOrder  db 'TIMELINE (CURRENT ORDER):$'
tOf10    db '/ 10$'
tSorted  db 'ORDER: SORTED BY TIME$'
tOrig    db 'ORDER: ORIGINAL LOG$'
tYes     db 'YES$'
tNo      db 'NO $'
tSlash   db '/$'
vHelp    db 'N NEXT  P PREV  F FLAG  S SORT  A ANALYZE  B CASES  Q MENU$'
tStage3  db 'RULE ANALYSIS IS ADDED IN THE NEXT STAGE.$'

; ---------- stage 3: analysis data ----------
ruleRes  db 3 dup(0)        ; 1 = rule condition met
refTime  dw 0               ; reference time used by the window checks

rn0 db 'DOOR OPENED WITHOUT VALID AUTHORIZATION$'
rn1 db 'CAMERA OFFLINE JUST BEFORE THE DOOR EVENT$'
rn2 db 'FAILED LOGIN OR ALARM OFF SOON AFTER DOOR EVENT$'
ra0 db 'SOURCE AND BACKUP RECORD COUNTS DIFFER$'
ra1 db 'BACKUP INTERRUPTED JUST BEFORE THE MISMATCH$'
ra2 db 'CHECKSUM VALUES DIFFER$'
rc0 db 'SENSOR DELTA ABOVE +10 OR BELOW -10$'
rc1 db 'POWER FLUCTUATION BEFORE SENSOR DEVIATION$'
rc2 db 'ALARM AND CAMERA FAILED SOON AFTER FLUCTUATION$'
ruleTxtPtr dw offset rn0,offset rn1,offset rn2
           dw offset ra0,offset ra1,offset ra2
           dw offset rc0,offset rc1,offset rc2

vd0 db 'POSSIBLE UNAUTHORIZED-ACCESS PATTERN DETECTED$'
vd1 db 'POSSIBLE BACKUP / INTEGRITY FAILURE PATTERN DETECTED$'
vd2 db 'POSSIBLE POWER-RELATED MONITORING FAILURE DETECTED$'
verdPtr dw offset vd0,offset vd1,offset vd2
vNone   db 'PATTERN NOT CONFIRMED BY THE CONDITIONS TESTED$'

anHdr   db 'RULE CHECK RESULTS$'
anRules db 'CONDITIONS TESTED:$'
anVerd  db 'FINDING:$'
anFlag  db 'RECORDS YOU FLAGGED:$'
tMet    db 'MET$'
tNotMet db 'NOT MET$'
anKey   db 'PRESS ANY KEY TO CONTINUE TO THE QUESTIONS$'

; ---------- GUI strings ----------
hdrMenu db 'MAIN MENU$'
tBig    db 'T R A C E L O C K$'
k1 db '1$'
k2 db '2$'
k3 db '3$'
k4 db '4$'
mt1 db 'START INVESTIGATION$'
mt2 db 'VIEW INSTRUCTIONS$'
mt3 db 'TOP INVESTIGATORS$'
mt4 db 'EXIT SYSTEM$'
ftMenu db 'PRESS 1-4 TO CHOOSE AN OPTION$'
kc1 db 'CASE 1$'
kc2 db 'CASE 2$'
kc3 db 'CASE 3$'
cd0 db 'UNAUTHORIZED ACCESS$'
cd1 db 'BACKUP INTEGRITY$'
cd2 db 'POWER AND SENSORS$'
tRecs db '10 EVENT RECORDS$'
tSevHdr db 'SEVERITY LEVEL$'
tOf5    db '/ 5$'
sCrit   db 'CRITICAL$'
sElev   db 'ELEVATED$'
sLow    db 'LOW$'
tFlagYes db ' FLAGGED AS EVIDENCE   $'
tFlagNo  db 'NOT FLAGGED$'
tRankHd  db 'RANK      SCORE$'

; ---------- stage 4: questions, scoring, report ----------
seen        db 30 dup(0)    ; 1 = record was shown in the evidence viewer
; key evidence per case (1 = required evidence record)
reqEv       db 0,0,0,1,0,1,0,1,0,0      ; case 1: door open, camera off, failed login
            db 1,0,0,0,1,0,1,0,0,0      ; case 2: backup interrupt, checksum, count mismatch
            db 1,0,0,1,1,0,0,0,0,0      ; case 3: alarm failure, sensor abnormal, power fluct
verdictMet  db 0            ; 1 = all three rule conditions were met
qCur        db 0            ; current question 0..2
qIdx        db 0            ; case*3 + question
quizRight   db 0
quizWrong   db 0
concOK      db 0            ; 1 = final conclusion matches the rule result
cfCnt       db 0            ; key evidence flagged correctly
wfCnt       db 0            ; non-key records flagged
seenCnt     db 0            ; records viewed
ptsEv       dw 0
ptsQ        dw 0
ptsConc     dw 0
ptsDone     dw 0
penalty     dw 0
finalScore  dw 0

q0 db 'WHAT HAPPENED JUST BEFORE THE RESTRICTED DOOR OPENED?$'
q1 db 'WHERE DID THE FAILED LOGIN HAPPEN?$'
q2 db 'WHAT DOES THE EVIDENCE SUPPORT?$'
q3 db 'WHAT HAPPENED JUST BEFORE THE COUNT MISMATCH?$'
q4 db 'HOW MANY RECORDS ARE MISSING FROM THE BACKUP?$'
q6 db 'WHICH EVENT CAME FIRST?$'
q7 db 'WHAT WAS THE PRESSURE DEVIATION VALUE?$'
qPtr dw offset q0,offset q1,offset q2
     dw offset q3,offset q4,offset q2
     dw offset q6,offset q7,offset q2

o0  db 'GUARD PATROL$'
o1  db 'CAMERA WENT OFFLINE$'
o2  db 'ALARM WAS DISABLED$'
o3  db 'MAIN_GATE$'
o4  db 'LAB_B$'
o5  db 'SERVER$'
o6  db 'NORMAL ACTIVITY ONLY$'
o7  db 'A POSSIBLE UNAUTHORIZED-ACCESS PATTERN$'
o8  db 'PROOF OF WHO IS GUILTY$'
o9  db 'ARCHIVE WAS OPENED$'
o10 db 'BACKUP WAS INTERRUPTED$'
o11 db 'EXPORT FINISHED$'
o12 db '4 RECORDS$'
o13 db '16 RECORDS$'
o14 db '120 RECORDS$'
o16 db 'A POSSIBLE BACKUP/INTEGRITY FAILURE$'
o18 db 'POWER FLUCTUATION$'
o19 db 'SENSOR DEVIATION$'
o20 db 'ALARM FAILURE$'
o21 db '+18$'
o22 db '-12$'
o23 db '-15$'
o25 db 'A POSSIBLE POWER-RELATED FAILURE$'
qOptPtr dw offset o0,offset o1,offset o2
        dw offset o3,offset o4,offset o5
        dw offset o6,offset o7,offset o8
        dw offset o9,offset o10,offset o11
        dw offset o12,offset o13,offset o14
        dw offset o6,offset o16,offset o8
        dw offset o18,offset o19,offset o20
        dw offset o21,offset o22,offset o23
        dw offset o6,offset o25,offset o8
qAns db 2,3,2, 2,1,2, 1,3,2          ; correct option (1..3) per question

tQuest  db 'QUESTION$'
tOf3    db 'OF 3$'
ftQuiz  db 'PRESS 1, 2 OR 3 TO ANSWER$'
cqHdr   db 'FINAL CONCLUSION$'
cqText  db 'BASED ON THE RULE CHECK, WHAT IS YOUR CONCLUSION?$'
cq1     db 'A POSSIBLE PATTERN IS DETECTED$'
cq2     db 'THE PATTERN IS NOT CONFIRMED$'
ftConc  db 'PRESS 1 OR 2 TO ANSWER$'
rpHdr   db 'INVESTIGATION REPORT$'
rl1     db 'EVIDENCE FLAGGED CORRECTLY$'
rl2     db 'QUESTIONS ANSWERED CORRECTLY$'
rl3     db 'FINAL CONCLUSION$'
rl4     db 'EVIDENCE REVIEW COMPLETED$'
rl5     db 'PENALTIES (WRONG FLAGS / ANSWERS)$'
rl6     db 'FINAL SCORE$'
tOf30   db '/ 30$'
tOf100  db '/ 100$'
oSolved db ' CASE SOLVED - STRONG INVESTIGATION$'
oPart   db ' PARTIALLY SOLVED - REVIEW THE EVIDENCE AGAIN$'
oLow    db ' MORE REVIEW NEEDED$'
ftRep   db 'PRESS ANY KEY TO RETURN TO THE MENU$'

.code
; ==========================================================
;  MAIN LOOP  (R4): one state per screen, JMP back each time
; ==========================================================
main proc
    mov ax, @data
    mov ds, ax
    mov state, 0
    call InitScreen

mainLoop:
    mov al, state
    cmp al, 0
    jne ml1
    call StateMenu
    jmp mainLoop
ml1:
    cmp al, 1
    jne ml2
    call StateCase
    jmp mainLoop
ml2:
    cmp al, 2
    jne ml3
    call StateBrief
    jmp mainLoop
ml3:
    cmp al, 3
    jne ml4
    call StateView
    jmp mainLoop
ml4:
    cmp al, 4
    jne ml5
    call StateInstr
    jmp mainLoop
ml5:
    cmp al, 5
    jne ml6
    call StateTop
    jmp mainLoop
ml6:
    cmp al, 7
    jne ml7
    call StateAnalysis
    jmp mainLoop
ml7:
    cmp al, 8
    jne ml8
    call StateQuiz
    jmp mainLoop
ml8:
    cmp al, 9
    jne ml9
    call StateReport
    jmp mainLoop
ml9:                        ; state 6 = exit
    mov ax, 0003h           ; restore normal text mode and cursor
    int 10h
    mov ax, 4C00h
    int 21h
main endp

; ==========================================================
;  FOUNDATION PROCEDURES
; ==========================================================

; InitScreen - 80x25 text mode and hidden cursor, done ONCE
InitScreen proc
    push ax
    push cx
    mov ax, 0003h
    int 10h
    mov ah, 01h
    mov cx, 2000h
    int 10h
    pop cx
    pop ax
    ret
InitScreen endp

; ClearScreen - ONE BIOS call (INT 10h, AH=06h scroll window up with
; AL=0 clears the whole window). Much faster in emu8086 than a
; 2000-iteration rep stosw loop.
ClearScreen proc
    push ax
    push bx
    push cx
    push dx
    mov ax, 0600h           ; AL=0 -> clear entire window
    mov bh, 07h             ; grey on black
    xor cx, cx              ; top-left  row 0, col 0
    mov dx, 184Fh           ; bottom-right row 24, col 79
    int 10h
    pop dx
    pop cx
    pop bx
    pop ax
    ret
ClearScreen endp

; DrawBar(row, col, width) - fills cells with spaces in colour 'attr'
DrawBar proc
    push bp
    mov bp, sp
    push ax
    push bx
    push cx
    push dx
    push di
    push es
    mov ax, 0B800h
    mov es, ax
    mov ax, [bp+8]          ; row
    mov bx, 80
    mul bx                  ; row * 80
    add ax, [bp+6]          ; + column
    shl ax, 1
    mov di, ax
    mov cx, [bp+4]          ; width
    mov ah, attr
    mov al, ' '
    cld
    rep stosw
    pop es
    pop di
    pop dx
    pop cx
    pop bx
    pop ax
    pop bp
    ret 6
DrawBar endp

; DrawBox(row, col, height, width) - double-line frame in colour 'attr'
DrawBox proc
    push bp
    mov bp, sp
    push ax
    push bx
    push cx
    push dx
    mov cx, [bp+4]          ; width
    mov bx, [bp+8]          ; column
dbHor:
    mov ah, attr
    mov al, 0CDh            ; horizontal line
    push word ptr [bp+10]   ; top row
    push bx
    push ax
    call PutChar
    mov dx, [bp+10]
    add dx, [bp+6]
    dec dx                  ; bottom row
    push dx
    push bx
    push ax
    call PutChar
    inc bx
    loop dbHor
    mov cx, [bp+6]
    sub cx, 2               ; rows between top and bottom
    mov bx, [bp+10]
    inc bx
dbVer:
    mov ah, attr
    mov al, 0BAh            ; vertical line
    push bx
    push word ptr [bp+8]    ; left edge
    push ax
    call PutChar
    mov dx, [bp+8]
    add dx, [bp+4]
    dec dx                  ; right edge column
    push bx
    push dx
    push ax
    call PutChar
    inc bx
    loop dbVer
    mov ah, attr            ; four corners
    mov al, 0C9h
    push word ptr [bp+10]
    push word ptr [bp+8]
    push ax
    call PutChar
    mov al, 0BBh
    push word ptr [bp+10]
    mov dx, [bp+8]
    add dx, [bp+4]
    dec dx
    push dx
    push ax
    call PutChar
    mov al, 0C8h
    mov bx, [bp+10]
    add bx, [bp+6]
    dec bx
    push bx
    push word ptr [bp+8]
    push ax
    call PutChar
    mov al, 0BCh
    push bx
    push dx
    push ax
    call PutChar
    pop dx
    pop cx
    pop bx
    pop ax
    pop bp
    ret 8
DrawBox endp

; DrawHeader - DX = sub-title offset ; blue title bar on row 0
DrawHeader proc
    push ax
    mov attr, aTitle
    BAR 0, 0, 80
    PSTR 0, 2, tTitle
    PSTRD 0, 14
    mov attr, aWhite
    pop ax
    ret
DrawHeader endp

; DrawFooter - DX = text offset ; grey key-help bar on row 24
DrawFooter proc
    push ax
    mov attr, aBar
    BAR 24, 0, 80
    PSTRD 24, 2
    mov attr, aWhite
    pop ax
    ret
DrawFooter endp

; ReadKey - waits for a key, returns uppercase ASCII in AL  (R7)
ReadKey proc
    mov ah, 00h
    int 16h
    cmp al, 'a'
    jb  rkDone              ; unsigned: below 'a'
    cmp al, 'z'
    ja  rkDone              ; unsigned: above 'z'
    sub al, 20h             ; lowercase -> uppercase by ASCII code
rkDone:
    ret
ReadKey endp

; PutChar(row, col, attr:char) - R1, R6
; offset = (row*80 + col) * 2 ; physical = B8000h + offset
PutChar proc
    push bp
    mov bp, sp
    push ax
    push bx
    push cx
    push es
    mov ax, 0B800h
    mov es, ax
    mov ax, [bp+8]          ; row
    mov bx, ax
    mov cl, 6
    shl ax, cl              ; row*64
    mov cl, 4
    shl bx, cl              ; row*16
    add ax, bx              ; row*80
    add ax, [bp+6]          ; + column
    shl ax, 1               ; * 2 bytes per cell
    mov bx, ax
    mov ax, [bp+4]          ; attribute:character
    mov es:[bx], ax
    pop es
    pop cx
    pop bx
    pop ax
    pop bp
    ret 6
PutChar endp

; PrintNumber(row, col, value) - unsigned decimal  (R6 local, R7)
PrintNumber proc
    push bp
    mov bp, sp
    sub sp, 2               ; local variable [bp-2] = current column
    push ax
    push bx
    push cx
    push dx
    mov ax, [bp+6]
    mov [bp-2], ax
    mov ax, [bp+4]
    mov bx, 10
    xor cx, cx
pnNext:
    xor dx, dx
    div bx
    push dx                 ; remainders come out last digit first
    inc cx
    cmp ax, 0
    jne pnNext
pnPrint:
    pop dx
    add dl, '0'             ; digit -> ASCII
    mov dh, attr
    push word ptr [bp+8]
    push word ptr [bp-2]
    push dx
    call PutChar
    inc word ptr [bp-2]
    loop pnPrint
    pop dx
    pop cx
    pop bx
    pop ax
    mov sp, bp
    pop bp
    ret 6
PrintNumber endp

; PrintSigned(row, col, value) - signed word with + or - sign
PrintSigned proc
    push bp
    mov bp, sp
    push ax
    push bx
    push dx
    mov ax, [bp+4]
    mov bx, [bp+6]
    cmp ax, 0
    jl  sgNeg               ; SIGNED jump: negative value
    je  sgNum               ; zero: no sign
    mov dl, '+'
    mov dh, attr
    jmp sgDraw
sgNeg:
    neg ax                  ; magnitude
    mov dl, '-'
    mov dh, attr
sgDraw:
    push word ptr [bp+8]
    push bx
    push dx
    call PutChar
    inc bx
sgNum:
    push word ptr [bp+8]
    push bx
    push ax
    call PrintNumber
    pop dx
    pop bx
    pop ax
    pop bp
    ret 6
PrintSigned endp

; PrintStr(row, col, string offset) - '$'-terminated, via PutChar
PrintStr proc
    push bp
    mov bp, sp
    push ax
    push bx
    push si
    mov bx, [bp+6]
    mov si, [bp+4]
psLoop:
    mov al, [si]            ; register-indirect addressing
    cmp al, '$'
    je  psDone
    mov ah, attr
    push word ptr [bp+8]
    push bx
    push ax
    call PutChar
    inc bx
    inc si
    jmp psLoop
psDone:
    pop si
    pop bx
    pop ax
    pop bp
    ret 6
PrintStr endp

; ==========================================================
;  CASE DATA PROCEDURES
; ==========================================================

; LoadCase - AL = case 0..2 ; sets base, resets eventOrder to 0..9
LoadCase proc
    push ax
    push bx
    push cx
    push si
    mov curCase, al
    mov bl, 10
    mul bl                  ; AX = case * 10
    mov caseBase, al
    mov cursor, 0
    mov sortedFlag, 0
    mov cx, 10
    mov si, offset eventOrder
    xor al, al
lcLoop:
    mov [si], al
    inc si
    inc al
    loop lcLoop
    mov al, caseBase        ; fresh evidence flags and viewed marks for this case
    xor ah, ah
    mov si, ax
    mov cx, 10
lcClr:
    mov bx, offset flagged
    mov byte ptr [bx+si], 0
    mov bx, offset seen
    mov byte ptr [bx+si], 0
    inc si
    loop lcClr
    pop si
    pop cx
    pop bx
    pop ax
    ret
LoadCase endp

; GetRec - recIdx = caseBase + eventOrder[cursor]
GetRec proc
    push ax
    push si
    mov al, cursor
    xor ah, ah
    mov si, offset eventOrder
    add si, ax
    mov al, [si]
    add al, caseBase
    mov recIdx, al
    push bx
    xor ah, ah
    mov si, ax
    mov bx, offset seen
    mov byte ptr [bx+si], 1 ; remember that this record was reviewed
    pop bx
    pop si
    pop ax
    ret
GetRec endp

; LoadWordRec - BX = word array offset ; returns AX = array[recIdx]
LoadWordRec proc
    push si
    mov al, recIdx
    xor ah, ah
    mov si, ax
    shl si, 1               ; word index = record * 2
    mov ax, [bx+si]         ; base + index addressing
    pop si
    ret
LoadWordRec endp

; LoadByteRec - BX = byte array offset ; returns AL = array[recIdx]
LoadByteRec proc
    push si
    mov al, recIdx
    xor ah, ah
    mov si, ax
    mov al, [bx+si]
    pop si
    ret
LoadByteRec endp

; ToggleFlag - flips the evidence flag of the shown record
ToggleFlag proc
    push ax
    push bx
    push si
    call GetRec
    mov al, recIdx
    xor ah, ah
    mov si, ax
    mov bx, offset flagged
    xor byte ptr [bx+si], 1
    pop si
    pop bx
    pop ax
    ret
ToggleFlag endp

; SortTimeline - BUBBLE SORT of eventOrder by times[]  (R5)
; Sorts INDEXES so every field of a record stays together.
SortTimeline proc
    push ax
    push cx
    push dx
    push si
    push di
    mov cx, 9               ; passes
stOuter:
    push cx
    mov si, offset eventOrder
stInner:
    mov al, [si]            ; left record
    add al, caseBase
    xor ah, ah
    shl ax, 1
    mov di, offset times
    add di, ax
    mov dx, [di]            ; left time
    mov al, [si+1]          ; right record
    add al, caseBase
    xor ah, ah
    shl ax, 1
    mov di, offset times
    add di, ax
    mov ax, [di]            ; right time
    cmp dx, ax
    jbe stNoSwap            ; UNSIGNED: times are plain non-negative numbers;
                            ; equal times are not swapped (stable)
    mov al, [si]
    xchg al, [si+1]
    mov [si], al
stNoSwap:
    inc si
    loop stInner
    pop cx
    loop stOuter
    pop di
    pop si
    pop dx
    pop cx
    pop ax
    ret
SortTimeline endp

; ==========================================================
;  SCREEN DRAWING  (coloured text-mode GUI: boxes, bars, gauge)
; ==========================================================
DrawMenu proc
    push ax
    push dx
    call ClearScreen
    mov dx, offset hdrMenu
    call DrawHeader
    COLOR aCyan
    BOX 3, 20, 17, 40
    COLOR aYellow
    PSTR 5, 31, tBig
    COLOR aGrey
    PSTR 6, 25, tSub
    COLOR aCyan
    PSTR 9, 28, k1
    PSTR 11, 28, k2
    PSTR 13, 28, k3
    PSTR 15, 28, k4
    COLOR aWhite
    PSTR 9, 31, mt1
    PSTR 11, 31, mt2
    PSTR 13, 31, mt3
    PSTR 15, 31, mt4
    COLOR aGrey
    PSTR 17, 28, mSel
    mov dx, offset ftMenu
    call DrawFooter
    COLOR aWhite
    pop dx
    pop ax
    ret
DrawMenu endp

DrawCaseSelect proc
    push ax
    push dx
    call ClearScreen
    mov dx, offset csHdr
    call DrawHeader

    COLOR aRed                  ; case 1 card
    BOX 4, 2, 13, 24
    PSTR 6, 4, kc1
    COLOR aWhite
    PSTR 8, 4, cn0
    COLOR aGrey
    PSTR 10, 4, cd0
    PSTR 14, 4, tRecs

    COLOR aYellow               ; case 2 card
    BOX 4, 28, 13, 24
    PSTR 6, 30, kc2
    COLOR aWhite
    PSTR 8, 30, cn1
    COLOR aGrey
    PSTR 10, 30, cd1
    PSTR 14, 30, tRecs

    COLOR aCyan                 ; case 3 card
    BOX 4, 54, 13, 24
    PSTR 6, 56, kc3
    COLOR aWhite
    PSTR 8, 56, cn2
    COLOR aGrey
    PSTR 10, 56, cd2
    PSTR 14, 56, tRecs

    COLOR aGrey
    PSTR 19, 20, csNote
    mov dx, offset csHelp
    call DrawFooter
    COLOR aWhite
    pop dx
    pop ax
    ret
DrawCaseSelect endp

DrawBrief proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    call ClearScreen
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset casePtr
    mov dx, [bx+si]
    call DrawHeader
    COLOR aCyan
    BOX 3, 2, 13, 76
    COLOR aWhite
    mov al, curCase         ; first briefing line = case * 3
    mov bl, 3
    mul bl
    xor ah, ah
    mov si, ax
    shl si, 1               ; word index into briefPtr
    mov cx, 3
    mov di, 6               ; first text row
brLoop:
    mov bx, offset briefPtr
    mov dx, [bx+si]
    push di
    mov ax, 4
    push ax
    push dx
    call PrintStr
    add si, 2
    add di, 2
    loop brLoop
    COLOR aYellow
    PSTR 13, 4, bfNote
    mov dx, offset bfKeys
    call DrawFooter
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
DrawBrief endp

DrawInstr proc
    push ax
    push dx
    call ClearScreen
    mov dx, offset ins1
    call DrawHeader
    COLOR aCyan
    BOX 3, 8, 14, 64
    COLOR aWhite
    PSTR 5, 12, ins2
    PSTR 7, 12, ins3
    PSTR 9, 12, ins4
    PSTR 11, 12, ins5
    PSTR 13, 12, ins6
    mov dx, offset ins7
    call DrawFooter
    COLOR aWhite
    pop dx
    pop ax
    ret
DrawInstr endp

DrawTop proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    call ClearScreen
    mov dx, offset topHdr
    call DrawHeader
    COLOR aCyan
    BOX 3, 20, 12, 40
    COLOR aGrey
    PSTR 5, 26, tRankHd
    COLOR aWhite
    mov cx, 5
    mov si, 1               ; rank
    xor di, di              ; byte offset into topScores
    mov bx, offset topScores
tpLoop:
    mov ax, si
    add ax, 6               ; row
    push ax
    mov ax, 28
    push ax
    push si                 ; rank number
    call PrintNumber
    mov ax, si
    add ax, 6
    push ax
    mov ax, 38
    push ax
    mov dx, [bx+di]         ; base + index addressing
    push dx
    call PrintNumber
    add di, 2
    inc si
    loop tpLoop
    mov dx, offset topAny
    call DrawFooter
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
DrawTop endp

; ---------- evidence viewer, built from small procedures ----------
ViewHead proc                   ; row 2: record counter and sort status
    push ax
    push dx
    COLOR aGrey
    PSTR 2, 2, lbRecord
    COLOR aYellow
    mov al, cursor
    inc al
    xor ah, ah
    mov dx, ax
    PNUMD 2, 14
    COLOR aGrey
    PSTR 2, 17, tOf10
    cmp sortedFlag, 0
    je  vhOrig
    COLOR aGreen
    PSTR 2, 50, tSorted
    jmp vhDone
vhOrig:
    COLOR aGrey
    PSTR 2, 50, tOrig
vhDone:
    COLOR aWhite
    pop dx
    pop ax
    ret
ViewHead endp

ViewExtra2 proc                 ; case 2: source / backup count or checksum
    push ax
    push bx
    push dx
    COLOR aGrey
    PSTR 10, 3, lbVals
    COLOR aWhite
    mov bx, offset valA
    call LoadWordRec
    mov dx, ax
    PNUMD 10, 15
    PSTR 10, 21, tSlash
    mov bx, offset valB
    call LoadWordRec
    mov dx, ax
    PNUMD 10, 23
    pop dx
    pop bx
    pop ax
    ret
ViewExtra2 endp

ViewExtra3 proc                 ; case 3: signed sensor delta + power state
    push ax
    push bx
    push dx
    push si
    COLOR aGrey
    PSTR 10, 3, lbDelta
    PSTR 11, 3, lbPower
    COLOR aWhite
    mov bx, offset valA
    call LoadWordRec
    mov dx, ax
    PSIGND 10, 15
    mov bx, offset valB
    call LoadWordRec
    shl ax, 1
    mov si, ax
    mov bx, offset pwPtr
    mov dx, [bx+si]
    PSTRD 11, 15
    pop si
    pop dx
    pop bx
    pop ax
    ret
ViewExtra3 endp

ViewLeft proc                   ; left panel: the record fields
    push ax
    push bx
    push cx
    push dx
    push si
    COLOR aCyan
    BOX 3, 1, 12, 44
    COLOR aGrey
    PSTR 4, 3, lbID
    PSTR 5, 3, lbTime
    PSTR 6, 3, lbEvent
    PSTR 7, 3, lbLoc
    PSTR 9, 3, lbSev
    PSTR 13, 3, lbFlag
    mov al, curCase         ; case-specific flag label
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset flagLblPtr
    mov dx, [bx+si]
    PSTRD 8, 3
    COLOR aWhite
    mov al, recIdx
    sub al, caseBase
    inc al                  ; event id = position in case log + 1
    xor ah, ah
    mov dx, ax
    PNUMD 4, 15
    mov bx, offset times
    call LoadWordRec
    mov dx, ax
    PNUMD 5, 15
    COLOR aYellow
    mov bx, offset etype
    call LoadByteRec
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset evPtr
    mov dx, [bx+si]
    PSTRD 6, 15
    COLOR aWhite
    mov bx, offset loc
    call LoadByteRec
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset locPtr
    mov dx, [bx+si]
    PSTRD 7, 15
    mov al, curCase         ; flag text index = case*3 + flag
    mov bl, 3
    mul bl
    mov cl, al
    mov bx, offset flag
    call LoadByteRec
    add al, cl
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset flagTxtPtr
    mov dx, [bx+si]
    PSTRD 8, 15
    mov bx, offset sev
    call LoadByteRec
    xor ah, ah
    mov dx, ax
    PNUMD 9, 15
    cmp curCase, 1
    jne vlN2
    call ViewExtra2
    jmp vlFlag
vlN2:
    cmp curCase, 2
    jne vlFlag
    call ViewExtra3
vlFlag:
    mov bl, recIdx
    xor bh, bh
    mov si, bx
    mov bx, offset flagged
    mov al, [bx+si]
    cmp al, 0
    je  vlNo
    COLOR aYellow
    PSTR 13, 15, tYes
    jmp vlDone
vlNo:
    COLOR aGrey
    PSTR 13, 15, tNo
vlDone:
    COLOR aWhite
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
ViewLeft endp

ViewRight proc                  ; right panel: severity gauge and status
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    COLOR aGrey
    BOX 3, 47, 12, 32
    COLOR aCyan
    PSTR 4, 49, tSevHdr
    mov bx, offset sev
    call LoadByteRec
    xor ah, ah
    mov si, ax              ; SI = severity 1..5
    cmp si, 4
    jb  vrNotHi
    mov dh, aRed
    jmp vrCol
vrNotHi:
    cmp si, 3
    jne vrLow
    mov dh, aYellow
    jmp vrCol
vrLow:
    mov dh, aGreen
vrCol:
    xor di, di              ; cell 0..4
vrG:
    mov ax, di
    shl ax, 1
    add ax, 50
    mov bx, ax              ; column = 50 + cell*2
    cmp di, si
    jb  vrFill
    mov ah, 08h             ; dark grey light-shade block = empty cell
    mov al, 0B0h
    jmp vrDraw
vrFill:
    mov ah, dh              ; coloured solid block = filled cell
    mov al, 0DBh
vrDraw:
    mov cx, 6
    push cx
    push bx
    push ax
    call PutChar
    inc bx
    push cx
    push bx
    push ax
    call PutChar
    inc di
    cmp di, 5
    jb  vrG
    COLOR aGrey
    PSTR 8, 49, lbSev
    COLOR aWhite
    mov dx, si
    PNUMD 8, 61
    PSTR 8, 63, tOf5
    cmp si, 4
    jb  vrN1
    COLOR aRed
    PSTR 10, 49, sCrit
    jmp vrStat
vrN1:
    cmp si, 3
    jne vrN2
    COLOR aYellow
    PSTR 10, 49, sElev
    jmp vrStat
vrN2:
    COLOR aGreen
    PSTR 10, 49, sLow
vrStat:
    mov bl, recIdx
    xor bh, bh
    mov si, bx
    mov bx, offset flagged
    mov al, [bx+si]
    cmp al, 0
    je  vrNo
    COLOR aOk
    BAR 12, 48, 30
    PSTR 12, 50, tFlagYes
    jmp vrDone
vrNo:
    COLOR aGrey
    PSTR 12, 50, tFlagNo
vrDone:
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
ViewRight endp

ViewTimeline proc               ; bottom panel: the 10 times in current order
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    COLOR aCyan
    BOX 16, 1, 6, 78
    COLOR aGrey
    PSTR 17, 3, lbOrder
    xor di, di              ; k = 0
    mov cx, 10
tlLoop:                     ; R4: loop that prints the 10 times in order
    mov bx, offset eventOrder
    mov al, [bx+di]
    add al, caseBase
    xor ah, ah
    mov si, ax              ; SI = absolute record index
    mov bx, offset flagged
    mov dl, [bx+si]         ; DL = evidence flag of that record
    shl si, 1
    mov bx, offset times
    mov ax, [bx+si]
    push ax                 ; keep the time
    cmp dl, 1
    jne tlNF
    mov attr, aYellow       ; flagged evidence = yellow
    jmp tlGo
tlNF:
    cmp sortedFlag, 0
    je  tlGrey
    mov attr, aGreen        ; sorted = green
    jmp tlGo
tlGrey:
    mov attr, aGrey
tlGo:
    pop dx                  ; DX = time
    mov ax, di
    mov bl, 7
    mul bl
    add ax, 4
    mov bx, ax              ; column = 4 + k*7
    mov ax, 19
    push ax
    push bx
    push dx
    call PrintNumber
    mov al, cursor
    xor ah, ah
    cmp di, ax
    jne tlSkip
    mov ax, 20
    push ax
    push bx
    mov ax, 0B5Eh           ; cyan '^' marks the record being inspected
    push ax
    call PutChar
tlSkip:
    inc di
    dec cx
    jz  tlEnd
    jmp tlLoop
tlEnd:
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
ViewTimeline endp

; DrawViewer - the evidence inspector screen
DrawViewer proc
    push ax
    push bx
    push dx
    push si
    call ClearScreen
    call GetRec
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset casePtr
    mov dx, [bx+si]
    call DrawHeader
    call ViewHead
    call ViewLeft
    call ViewRight
    call ViewTimeline
    mov dx, offset vHelp
    call DrawFooter
    pop si
    pop dx
    pop bx
    pop ax
    ret
DrawViewer endp

; ==========================================================
;  STATE HANDLERS (each draws, reads a key, sets next state)
; ==========================================================
StateMenu proc
    push ax
    call DrawMenu
    call ReadKey
    cmp al, '1'
    jne smA
    mov state, 1
    jmp smDone
smA:
    cmp al, '2'
    jne smB
    mov state, 4
    jmp smDone
smB:
    cmp al, '3'
    jne smC
    mov state, 5
    jmp smDone
smC:
    cmp al, '4'
    jne smDone
    mov state, 6
smDone:
    pop ax
    ret
StateMenu endp

StateCase proc
    push ax
    call DrawCaseSelect
    call ReadKey
    cmp al, 'B'
    jne scPick
    mov state, 0
    jmp scDone
scPick:
    cmp al, '1'
    jb  scDone              ; unsigned: below '1'
    cmp al, '3'
    ja  scDone              ; unsigned: above '3'
    sub al, '1'             ; ASCII '1'..'3' -> case 0..2
    call LoadCase
    mov state, 2
scDone:
    pop ax
    ret
StateCase endp

StateBrief proc
    push ax
    call DrawBrief
    call ReadKey
    cmp al, 13              ; ENTER
    jne sbB
    mov state, 3
    jmp sbDone
sbB:
    cmp al, 'B'
    jne sbDone
    mov state, 1
sbDone:
    pop ax
    ret
StateBrief endp

StateView proc
    push ax
    call DrawViewer
svKey:
    call ReadKey
    cmp al, 'N'
    jne svP
    cmp cursor, 9
    jae svKey               ; unsigned: already on the last record
    inc cursor
    jmp svRedraw
svP:
    cmp al, 'P'
    jne svF
    cmp cursor, 0
    je  svKey
    dec cursor
    jmp svRedraw
svF:
    cmp al, 'F'
    jne svS
    call ToggleFlag
    jmp svRedraw
svS:
    cmp al, 'S'
    jne svA
    call SortTimeline
    mov sortedFlag, 1
    mov cursor, 0
    jmp svRedraw
svA:
    cmp al, 'A'
    jne svB
    mov state, 7            ; go to the analysis screen
    jmp svDone
svB:
    cmp al, 'B'
    jne svQ
    mov state, 1
    jmp svDone
svQ:
    cmp al, 'Q'
    jne svKey
    mov state, 0
    jmp svDone
svRedraw:
    call DrawViewer
    jmp svKey
svDone:
    pop ax
    ret
StateView endp

StateInstr proc
    push ax
    call DrawInstr
    call ReadKey
    mov state, 0
    pop ax
    ret
StateInstr endp

StateTop proc
    push ax
    call DrawTop
    call ReadKey
    mov state, 0
    pop ax
    ret
StateTop endp

; ==========================================================
;  STAGE 3 : CASE-SPECIFIC RULE CHECKS
;  Rules read the stored records directly, so the result does
;  not depend on whether the timeline was sorted first.
; ==========================================================

; FindType - AL = event type ; returns DI = absolute record index
;            of the first record of that type in the active case,
;            or DI = 0FFFFh if there is none
FindType proc
    push ax
    push bx
    push cx
    push dx
    push si
    mov dl, al
    xor cx, cx              ; CL = position 0..9
ftLoop:
    mov bx, offset etype
    mov al, caseBase
    add al, cl
    xor ah, ah
    mov si, ax
    mov al, [bx+si]         ; indexed access to the type array
    cmp al, dl
    je  ftFound
    inc cl
    cmp cl, 10
    jb  ftLoop              ; UNSIGNED: counter is never negative
    mov di, 0FFFFh
    jmp ftDone
ftFound:
    mov di, si
ftDone:
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
FindType endp

; GetTimeAt / GetValA / GetValB - DI = record index, returns AX
GetTimeAt proc
    push bx
    push si
    mov bx, offset times
    mov si, di
    shl si, 1
    mov ax, [bx+si]
    pop si
    pop bx
    ret
GetTimeAt endp

GetValA proc
    push bx
    push si
    mov bx, offset valA
    mov si, di
    shl si, 1
    mov ax, [bx+si]
    pop si
    pop bx
    ret
GetValA endp

GetValB proc
    push bx
    push si
    mov bx, offset valB
    mov si, di
    shl si, 1
    mov ax, [bx+si]
    pop si
    pop bx
    ret
GetValB endp

; SetRule - AL = rule number 0..2 ; marks the condition as met
SetRule proc
    push ax
    push bx
    push si
    xor ah, ah
    mov si, ax
    mov bx, offset ruleRes
    mov byte ptr [bx+si], 1
    pop si
    pop bx
    pop ax
    ret
SetRule endp

; InAfter - AX = event time ; AL = 1 if refTime <= time <= refTime+INCW
InAfter proc
    push bx
    mov bx, refTime
    cmp ax, bx
    jb  iaNo                ; UNSIGNED: event is before the reference
    sub ax, bx
    cmp ax, INCW
    ja  iaNo                ; UNSIGNED: event is too late
    mov al, 1
    jmp iaOut
iaNo:
    xor al, al
iaOut:
    pop bx
    ret
InAfter endp

; DetectNexus - unauthorized-access pattern
;  rule 0: restricted door opened with authorization flag 0
;  rule 1: camera offline shortly BEFORE the door event
;  rule 2: failed login or alarm disabled shortly AFTER the door event
DetectNexus proc
    push ax
    push bx
    push di
    mov al, 2               ; DOOR_OPEN
    call FindType
    cmp di, 0FFFFh
    jne dnHave
    jmp dnDone
dnHave:
    mov bx, offset flag
    cmp byte ptr [bx+di], 0
    jne dnTime              ; flag not 0 -> rule 0 not met
    mov al, 0
    call SetRule
dnTime:
    call GetTimeAt
    mov refTime, ax         ; door time = reference
    mov al, 1               ; CAMERA_OFFLINE
    call FindType
    cmp di, 0FFFFh
    je  dnC
    call GetTimeAt
    mov bx, refTime
    cmp ax, bx
    ja  dnC                 ; UNSIGNED: camera event after the door -> no
    sub bx, ax
    cmp bx, WIN
    ja  dnC                 ; UNSIGNED: gap larger than the window
    mov al, 1
    call SetRule
dnC:
    mov al, 3               ; FAILED_LOGIN
    call FindType
    cmp di, 0FFFFh
    je  dnAlarm
    call GetTimeAt
    call InAfter
    cmp al, 1
    jne dnAlarm
    mov al, 2
    call SetRule
    jmp dnDone
dnAlarm:
    mov al, 5               ; ALARM_DISABLED
    call FindType
    cmp di, 0FFFFh
    je  dnDone
    call GetTimeAt
    call InAfter
    cmp al, 1
    jne dnDone
    mov al, 2
    call SetRule
dnDone:
    pop di
    pop bx
    pop ax
    ret
DetectNexus endp

; DetectArchive - backup / integrity failure pattern
;  rule 0: source and backup counts differ (unsigned 16-bit)
;  rule 1: backup interruption shortly BEFORE the count mismatch
;  rule 2: checksum values differ (simple 16-bit comparison)
DetectArchive proc
    push ax
    push bx
    push dx
    push di
    mov al, 15              ; COUNT_MISMATCH
    call FindType
    cmp di, 0FFFFh
    jne daHave
    jmp daC
daHave:
    call GetTimeAt
    mov refTime, ax
    call GetValA
    mov dx, ax
    call GetValB
    cmp dx, ax
    je  daB                 ; equal counts -> rule 0 not met
    mov al, 0
    call SetRule
daB:
    mov al, 14              ; BACKUP_INTRPT
    call FindType
    cmp di, 0FFFFh
    je  daC
    call GetTimeAt
    mov bx, refTime
    cmp ax, bx
    ja  daC                 ; UNSIGNED: interruption after the mismatch
    sub bx, ax
    cmp bx, WIN
    ja  daC
    mov al, 1
    call SetRule
daC:
    mov al, 16              ; CHECKSUM_DIFF
    call FindType
    cmp di, 0FFFFh
    je  daDone
    call GetValA
    mov dx, ax
    call GetValB
    cmp dx, ax
    je  daDone
    mov al, 2
    call SetRule
daDone:
    pop di
    pop dx
    pop bx
    pop ax
    ret
DetectArchive endp

; DetectControl - power-related monitoring failure pattern
;  rule 0: SIGNED sensor delta above +SENTHR or below -SENTHR
;  rule 1: power fluctuation BEFORE the sensor deviation
;  rule 2: alarm failure and camera offline soon after the fluctuation
DetectControl proc
    push ax
    push bx
    push di
    mov al, 22              ; SENSOR_ABNORM
    call FindType
    cmp di, 0FFFFh
    je  dcA2
    call GetValA
    cmp ax, SENTHR
    jg  dcAok               ; SIGNED: above the positive threshold
dcA2:
    mov al, 23              ; PRESSURE_DEV
    call FindType
    cmp di, 0FFFFh
    je  dcB
    call GetValA
    cmp ax, -10
    jl  dcAok               ; SIGNED: below the negative threshold
    jmp dcB
dcAok:
    mov al, 0
    call SetRule
dcB:
    mov al, 21              ; POWER_FLUCT
    call FindType
    cmp di, 0FFFFh
    jne dcHave
    jmp dcDone
dcHave:
    call GetTimeAt
    mov refTime, ax
    mov al, 22
    call FindType
    cmp di, 0FFFFh
    je  dcC
    call GetTimeAt
    cmp ax, refTime
    jb  dcC                 ; UNSIGNED: sensor event earlier than the fluctuation
    mov al, 1
    call SetRule
dcC:
    mov al, 24              ; ALARM_FAILURE
    call FindType
    cmp di, 0FFFFh
    je  dcDone
    call GetTimeAt
    call InAfter
    cmp al, 1
    jne dcDone
    mov al, 1               ; CAMERA_OFFLINE
    call FindType
    cmp di, 0FFFFh
    je  dcDone
    call GetTimeAt
    call InAfter
    cmp al, 1
    jne dcDone
    mov al, 2
    call SetRule
dcDone:
    pop di
    pop bx
    pop ax
    ret
DetectControl endp

; DetectCase - clears the results, then runs the active case's rules
DetectCase proc
    push ax
    push cx
    push si
    mov cx, 3
    mov si, offset ruleRes
dsClr:
    mov byte ptr [si], 0
    inc si
    loop dsClr
    mov al, curCase
    cmp al, 0
    jne dsC1
    call DetectNexus
    jmp dsDone
dsC1:
    cmp al, 1
    jne dsC2
    call DetectArchive
    jmp dsDone
dsC2:
    call DetectControl
dsDone:
    mov si, offset ruleRes  ; verdictMet = 1 only if all 3 conditions are met
    mov al, [si]
    and al, [si+1]
    and al, [si+2]
    mov verdictMet, al
    pop si
    pop cx
    pop ax
    ret
DetectCase endp

; DrawAnalysis - rule results and the finding
DrawAnalysis proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    call ClearScreen
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset casePtr
    mov dx, [bx+si]
    call DrawHeader
    COLOR aCyan
    BOX 3, 2, 11, 76
    COLOR aGrey
    PSTR 4, 4, anRules
    mov al, curCase         ; first rule text = case * 3
    mov bl, 3
    mul bl
    xor ah, ah
    mov si, ax
    shl si, 1
    xor di, di              ; rule number 0..2
anLoop:
    mov attr, aWhite
    mov bx, offset ruleTxtPtr
    mov dx, [bx+si]
    mov ax, di
    shl ax, 1
    add ax, 6               ; rows 6, 8, 10
    push ax
    mov ax, 4
    push ax
    push dx
    call PrintStr
    mov bx, offset ruleRes
    mov al, [bx+di]
    cmp al, 1
    jne anNo
    mov attr, aGreen
    mov dx, offset tMet
    jmp anPut
anNo:
    mov attr, aRed
    mov dx, offset tNotMet
anPut:
    mov ax, di
    shl ax, 1
    add ax, 6
    push ax
    mov ax, 66
    push ax
    push dx
    call PrintStr
    add si, 2
    inc di
    cmp di, 3
    jb  anLoop

    mov bx, offset ruleRes  ; all three conditions must be met
    mov al, [bx]
    and al, [bx+1]
    and al, [bx+2]
    cmp al, 1
    jne anFail
    mov attr, aAlert        ; red banner = pattern detected
    BAR 15, 2, 76
    BAR 16, 2, 76
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset verdPtr
    mov dx, [bx+si]
    jmp anShow
anFail:
    mov attr, aBar          ; grey banner = not confirmed
    BAR 15, 2, 76
    BAR 16, 2, 76
    mov dx, offset vNone
anShow:
    PSTR 15, 4, anVerd
    PSTRD 16, 4

    mov al, caseBase        ; count the records the investigator flagged
    xor ah, ah
    mov si, ax
    mov cx, 10
    xor dx, dx
    mov bx, offset flagged
anCnt:
    mov al, [bx+si]
    xor ah, ah
    add dx, ax
    inc si
    loop anCnt
    COLOR aGrey
    PSTR 18, 4, anFlag
    COLOR aYellow
    PNUMD 18, 26
    COLOR aGrey
    PSTR 20, 2, bfNote
    mov dx, offset anKey
    call DrawFooter
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
DrawAnalysis endp

StateAnalysis proc
    push ax
    call DetectCase
    call DrawAnalysis
    call ReadKey
    mov state, 8            ; on to the investigator questions
    pop ax
    ret
StateAnalysis endp

; ==========================================================
;  STAGE 4 : QUESTIONS, SCORING, REPORT, LEADERBOARD
; ==========================================================

; ReadChoice - DL = highest accepted key ('2' or '3') ; returns AL = 1..n
ReadChoice proc
rcAgain:
    call ReadKey
    cmp al, '1'
    jb  rcAgain             ; unsigned: below '1'
    cmp al, dl
    ja  rcAgain             ; unsigned: above the highest option
    sub al, '0'             ; ASCII digit -> number
    ret
ReadChoice endp

DrawQuestion proc
    push ax
    push bx
    push cx
    push dx
    push si
    push di
    call ClearScreen
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset casePtr
    mov dx, [bx+si]
    call DrawHeader
    mov al, curCase         ; question number = case*3 + current
    mov bl, 3
    mul bl
    add al, qCur
    mov qIdx, al
    COLOR aCyan
    BOX 3, 6, 16, 68
    COLOR aGrey
    PSTR 5, 10, tQuest
    COLOR aYellow
    mov al, qCur
    inc al
    xor ah, ah
    mov dx, ax
    PNUMD 5, 19
    COLOR aGrey
    PSTR 5, 21, tOf3
    COLOR aWhite
    mov al, qIdx
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset qPtr
    mov dx, [bx+si]
    PSTRD 8, 10
    mov al, qIdx            ; first option = (case*3+q) * 3
    mov bl, 3
    mul bl
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov cx, 3
    mov di, 11              ; first option row
dqLoop:
    mov bx, offset qOptPtr
    mov dx, [bx+si]
    mov attr, aCyan
    push di
    mov ax, 10
    push ax
    mov ax, 4
    sub ax, cx              ; option number 1, 2, 3
    push ax
    call PrintNumber
    mov attr, aWhite
    push di
    mov ax, 13
    push ax
    push dx
    call PrintStr
    add si, 2
    add di, 2
    loop dqLoop
    mov dx, offset ftQuiz
    call DrawFooter
    COLOR aWhite
    pop di
    pop si
    pop dx
    pop cx
    pop bx
    pop ax
    ret
DrawQuestion endp

DrawConclusion proc
    push ax
    push dx
    call ClearScreen
    mov dx, offset cqHdr
    call DrawHeader
    COLOR aCyan
    BOX 3, 6, 12, 68
    COLOR aWhite
    PSTR 6, 10, cqText
    COLOR aCyan
    PSTR 9, 10, k1
    PSTR 11, 10, k2
    COLOR aWhite
    PSTR 9, 13, cq1
    PSTR 11, 13, cq2
    mov dx, offset ftConc
    call DrawFooter
    COLOR aWhite
    pop dx
    pop ax
    ret
DrawConclusion endp

; StateQuiz - 3 case questions + the final conclusion
StateQuiz proc
    push ax
    push bx
    push dx
    push si
    mov quizRight, 0
    mov quizWrong, 0
    mov concOK, 0
    mov qCur, 0
sqLoop:
    call DrawQuestion
    mov dl, '3'
    call ReadChoice         ; AL = chosen option 1..3
    mov dh, al
    mov al, qIdx
    xor ah, ah
    mov si, ax
    mov bx, offset qAns
    mov al, [bx+si]         ; correct option for this question
    cmp al, dh
    jne sqWrong
    inc quizRight
    jmp sqNext
sqWrong:
    inc quizWrong
sqNext:
    inc qCur
    cmp qCur, 3
    jb  sqLoop              ; unsigned: question counter
    call DrawConclusion
    mov dl, '2'
    call ReadChoice
    cmp al, 1
    je  sqC1
    cmp verdictMet, 0       ; chose "not confirmed"
    jne sqEnd
    mov concOK, 1
    jmp sqEnd
sqC1:
    cmp verdictMet, 1       ; chose "pattern detected"
    jne sqEnd
    mov concOK, 1
sqEnd:
    mov state, 9
    pop si
    pop dx
    pop bx
    pop ax
    ret
StateQuiz endp

; ComputeScore - 100-point model from the investigation document
;   evidence 30 + questions 30 + conclusion 30 + review 10
;   minus 5 per wrong flag / wrong answer / wrong conclusion, never below 0
ComputeScore proc
    push ax
    push bx
    push cx
    push si
    mov cfCnt, 0
    mov wfCnt, 0
    mov seenCnt, 0
    mov al, caseBase
    xor ah, ah
    mov si, ax
    mov cx, 10
csLoop:
    mov bx, offset flagged
    mov al, [bx+si]         ; did the investigator flag this record?
    mov bx, offset reqEv
    mov ah, [bx+si]         ; is it key evidence?
    cmp al, 1
    jne csSeen
    cmp ah, 1
    jne csWrong
    inc cfCnt
    jmp csSeen
csWrong:
    inc wfCnt
csSeen:
    mov bx, offset seen
    cmp byte ptr [bx+si], 1
    jne csNext
    inc seenCnt
csNext:
    inc si
    loop csLoop

    mov bl, 10
    mov al, cfCnt
    mul bl
    mov ptsEv, ax           ; 10 per key record flagged (max 30)
    mov al, quizRight
    mul bl
    mov ptsQ, ax            ; 10 per correct answer (max 30)
    xor ax, ax
    cmp concOK, 1
    jne csNC
    mov ax, 30
csNC:
    mov ptsConc, ax
    xor ax, ax
    cmp seenCnt, 10
    jb  csND                ; unsigned: not every record was viewed
    mov ax, 10
csND:
    mov ptsDone, ax

    mov al, wfCnt           ; penalties
    add al, quizWrong
    mov bl, concOK
    xor bl, 1               ; 1 if the conclusion was wrong
    add al, bl
    mov bl, 5
    mul bl
    mov penalty, ax

    mov ax, ptsEv
    add ax, ptsQ
    add ax, ptsConc
    add ax, ptsDone
    sub ax, penalty
    jge csOk                ; SIGNED: a negative total is clamped to zero
    xor ax, ax
csOk:
    mov finalScore, ax
    pop si
    pop cx
    pop bx
    pop ax
    ret
ComputeScore endp

; SortScores - BUBBLE SORT of the 5 leaderboard scores, highest first (R5)
SortScores proc
    push ax
    push cx
    push si
    mov cx, 4
ssOuter:
    push cx
    mov si, offset topScores
ssInner:
    mov ax, [si]
    cmp ax, [si+2]
    jae ssNo                ; unsigned: already in descending order
    xchg ax, [si+2]
    mov [si], ax
ssNo:
    add si, 2
    loop ssInner
    pop cx
    loop ssOuter
    pop si
    pop cx
    pop ax
    ret
SortScores endp

; UpdateTop - put the new score on the board if it beats the lowest one
UpdateTop proc
    push ax
    push si
    mov si, offset topScores
    add si, 8               ; 5th (lowest after sorting) entry
    mov ax, finalScore
    cmp ax, [si]
    jbe utNo                ; unsigned: not better than the lowest
    mov [si], ax
utNo:
    call SortScores
    pop si
    pop ax
    ret
UpdateTop endp

DrawReport proc
    push ax
    push bx
    push dx
    push si
    call ClearScreen
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset casePtr
    mov dx, [bx+si]
    call DrawHeader
    COLOR aCyan
    BOX 3, 10, 18, 60
    COLOR aWhite
    PSTR 5, 13, rl1
    PSTR 7, 13, rl2
    PSTR 9, 13, rl3
    PSTR 11, 13, rl4
    PSTR 13, 13, rl5
    COLOR aYellow
    mov dx, ptsEv
    PNUMD 5, 52
    mov dx, ptsQ
    PNUMD 7, 52
    mov dx, ptsConc
    PNUMD 9, 52
    mov dx, ptsDone
    PNUMD 11, 52
    COLOR aGrey
    PSTR 5, 57, tOf30
    PSTR 7, 57, tOf30
    PSTR 9, 57, tOf30
    PSTR 11, 57, tOf10
    COLOR aRed
    mov dx, penalty
    neg dx
    PSIGND 13, 52
    COLOR aGreen
    PSTR 15, 13, rl6
    mov dx, finalScore
    PNUMD 15, 52
    COLOR aGrey
    PSTR 15, 57, tOf100
    mov ax, finalScore      ; outcome banner
    cmp ax, 80
    jae drGood
    cmp ax, 50
    jae drMid
    mov attr, aAlert
    BAR 17, 11, 58
    PSTR 17, 11, oLow
    jmp drFind
drGood:
    mov attr, aOk
    BAR 17, 11, 58
    PSTR 17, 11, oSolved
    jmp drFind
drMid:
    mov attr, aBar
    BAR 17, 11, 58
    PSTR 17, 11, oPart
drFind:
    COLOR aWhite
    cmp verdictMet, 1
    jne drNone
    mov al, curCase
    xor ah, ah
    shl ax, 1
    mov si, ax
    mov bx, offset verdPtr
    mov dx, [bx+si]
    jmp drShow
drNone:
    mov dx, offset vNone
drShow:
    PSTRD 19, 13
    COLOR aGrey
    PSTR 22, 2, bfNote
    mov dx, offset ftRep
    call DrawFooter
    COLOR aWhite
    pop si
    pop dx
    pop bx
    pop ax
    ret
DrawReport endp

StateReport proc
    push ax
    call ComputeScore
    call UpdateTop
    call DrawReport
    call ReadKey
    mov state, 0            ; back to the main menu
    pop ax
    ret
StateReport endp

end main