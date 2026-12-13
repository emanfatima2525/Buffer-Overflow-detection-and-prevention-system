; ============================================================
;  Topic 6: Buffer Overflow Detection & Prevention
;  STEP 9: Automated test suite with PASS/FAIL report
;  Assembler: MASM 32-bit + Irvine32
; ============================================================
INCLUDE Irvine32.inc

BUF_SIZE EQU 16
CANARY_OFF   EQU 16
RET_OFF      EQU 20
FRAME_SIZE   EQU 56
CANARY_VAL   EQU 0DEADBEEFh
CANARY_KEY   EQU 0A5C3E1F0h
RET_ADDR     EQU 00401000h
MAX_INPUT EQU 99
NUM_TESTS    EQU 7

.data
frame        BYTE FRAME_SIZE DUP(0)
curTest      DWORD 0
passCount    DWORD 0
failCount    DWORD 0
copyMode     DWORD 0            ; 0 = protected, 1 = unsafe demo
srcPtr       DWORD 0
inputLen     DWORD 0
copied       DWORD 0
gotCode      DWORD 0
gotMask      DWORD 0
okFlag       DWORD 0            ; 1 = test passed

; ---- test inputs ----
s1           BYTE "Hello", 0
s2           BYTE 0
s3           BYTE "AB", 09h, "CD", 0
s4           BYTE "AAAAAAAAAAAAAAAA", 0
s5           BYTE "AAAAAAAAAAAAAAAABBBBCCCCDDDD", 0
s7           BYTE 100 DUP('A'), 0

; ---- test names ----
n1           BYTE "Normal input (protected)", 0
n2           BYTE "Empty input", 0
n3           BYTE "Tab character", 0
n4           BYTE "Boundary, 16 bytes (protected)", 0
n5           BYTE "Malicious, 28 bytes (protected)", 0
n6           BYTE "Malicious, 28 bytes (unsafe demo)", 0
n7           BYTE "Too long, 100 characters", 0

; ---- per-test tables (index = test number, 0-based) ----
tName        DWORD OFFSET n1, OFFSET n2, OFFSET n3, OFFSET n4
             DWORD OFFSET n5, OFFSET n6, OFFSET n7
tIn          DWORD OFFSET s1, OFFSET s2, OFFSET s3, OFFSET s4
             DWORD OFFSET s5, OFFSET s5, OFFSET s7
tMode        DWORD 0, 0, 0, 0, 0, 1, 0
tExpCode     DWORD 0, 1, 2, 0, 0, 0, 3
tExpCopied   DWORD 5, 0, 0, 16, 16, 28, 0
tExpMask     DWORD 0, 0, 0, 0, 0, 3, 0

titleMsg     BYTE "Topic 6 - Step 9: Automated test suite", 0
lblTest      BYTE "Test ", 0
lblColon     BYTE ": ", 0
lblArrow     BYTE " -> ", 0
msgPass      BYTE "PASS", 0
msgFail      BYTE "FAIL", 0
msgCopied    BYTE " [copied ", 0
msgMask      BYTE ", mask ", 0
msgCode      BYTE " [validation code ", 0
msgClose     BYTE "]", 0
msgPassed    BYTE "Passed: ", 0
msgFailed    BYTE "Failed: ", 0
msgOf        BYTE " / ", 0

.code
main PROC
    mov  edx, OFFSET titleMsg
    call WriteString
    call Crlf
    call Crlf

    mov  curTest, 0
mt_loop:
    mov  eax, curTest
    cmp  eax, NUM_TESTS
    jae  mt_summary
    call RunSuiteTest
    inc  curTest
    jmp  mt_loop

mt_summary:
    call Crlf
    mov  edx, OFFSET msgPassed
    call WriteString
    mov  eax, passCount
    call WriteDec
    mov  edx, OFFSET msgOf
    call WriteString
    mov  eax, NUM_TESTS
    call WriteDec
    call Crlf
    mov  edx, OFFSET msgFailed
    call WriteString
    mov  eax, failCount
    call WriteDec
    call Crlf
    exit
main ENDP

; ------------------------------------------------------------
; RunSuiteTest: runs test number curTest and prints PASS or FAIL
; ------------------------------------------------------------
RunSuiteTest PROC
    mov  edx, OFFSET lblTest
    call WriteString
    mov  eax, curTest
    inc  eax
    call WriteDec
    mov  edx, OFFSET lblColon
    call WriteString
    mov  eax, curTest
    mov  edx, DWORD PTR tName[eax*4]
    call WriteString

    mov  okFlag, 1

    ; set copy mode and input pointer for this test
    mov  eax, curTest
    mov  ebx, DWORD PTR tMode[eax*4]
    mov  copyMode, ebx
    mov  esi, DWORD PTR tIn[eax*4]
    mov  srcPtr, esi

    ; ---- check validation result ----
    call ValidateInput          ; EAX = 0 ok, 1 empty, 2 bad, 3 long
    mov  gotCode, eax
    mov  ebx, curTest
    cmp  eax, DWORD PTR tExpCode[ebx*4]
    je   rst_code_ok
    mov  okFlag, 0
rst_code_ok:
    cmp  gotCode, 0
    jne  rst_report             ; rejected input: no copy to check

    ; ---- valid input: copy and check frame ----
    call InitFrame
    mov  esi, srcPtr
    call StrLen
    mov  inputLen, eax

    mov  esi, srcPtr
    cmp  copyMode, 1
    je   rst_unsafe
    call SafeCopy
    jmp  rst_copied
rst_unsafe:
    call UnsafeCopy
rst_copied:
    mov  copied, eax
    call CheckFrame
    mov  gotMask, eax

    mov  ebx, curTest
    mov  ecx, DWORD PTR tExpCopied[ebx*4]
    cmp  copied, ecx
    je   rst_copy_ok
    mov  okFlag, 0
rst_copy_ok:
    mov  ecx, DWORD PTR tExpMask[ebx*4]
    cmp  gotMask, ecx
    je   rst_report
    mov  okFlag, 0

rst_report:
    ; ---- details ----
    cmp  gotCode, 0
    jne  rst_detail_code
    mov  edx, OFFSET msgCopied
    call WriteString
    mov  eax, copied
    call WriteDec
    mov  edx, OFFSET msgMask
    call WriteString
    mov  eax, gotMask
    call WriteHex
    mov  edx, OFFSET msgClose
    call WriteString
    jmp  rst_verdict
rst_detail_code:
    mov  edx, OFFSET msgCode
    call WriteString
    mov  eax, gotCode
    call WriteDec
    mov  edx, OFFSET msgClose
    call WriteString

rst_verdict:
    mov  edx, OFFSET lblArrow
    call WriteString
    cmp  okFlag, 1
    je   rst_pass
    mov  edx, OFFSET msgFail
    call WriteString
    inc  failCount
    jmp  rst_nl
rst_pass:
    mov  edx, OFFSET msgPass
    call WriteString
    inc  passCount
rst_nl:
    call Crlf
    ret
RunSuiteTest ENDP

; ------------------------------------------------------------
; InitFrame: zero frame, store XOR-encoded canary and legit RA
; ------------------------------------------------------------
InitFrame PROC
    mov  edi, OFFSET frame
    mov  ecx, FRAME_SIZE
    xor  eax, eax
    rep  stosb
    mov  eax, CANARY_VAL
    xor  eax, CANARY_KEY
    mov  DWORD PTR [frame + CANARY_OFF], eax
    mov  DWORD PTR [frame + RET_OFF], RET_ADDR
    ret
InitFrame ENDP

; ------------------------------------------------------------
; SafeCopy (protected): ESI = source, EAX = bytes copied
; ------------------------------------------------------------
SafeCopy PROC
    mov  edi, OFFSET frame
    xor  ecx, ecx
sc_loop:
    mov  al, [esi + ecx]
    cmp  al, 0
    je   sc_done
    cmp  ecx, BUF_SIZE          ; bounds check BEFORE every write
    jae  sc_done
    mov  [edi + ecx], al
    inc  ecx
    jmp  sc_loop
sc_done:
    mov  eax, ecx
    ret
SafeCopy ENDP

; ------------------------------------------------------------
; UnsafeCopy (VULNERABLE demo): no bounds check, stops at frame end
; ------------------------------------------------------------
UnsafeCopy PROC
    mov  edi, OFFSET frame
    xor  ecx, ecx
uc_loop:
    mov  al, [esi + ecx]
    cmp  al, 0
    je   uc_done
    cmp  ecx, FRAME_SIZE
    jae  uc_done
    mov  [edi + ecx], al
    inc  ecx
    jmp  uc_loop
uc_done:
    mov  eax, ecx
    ret
UnsafeCopy ENDP

; ------------------------------------------------------------
; CheckFrame: EAX = mask (bit0 canary bad, bit1 RA changed)
; ------------------------------------------------------------
CheckFrame PROC
    xor  ecx, ecx
    mov  eax, DWORD PTR [frame + CANARY_OFF]
    xor  eax, CANARY_KEY
    cmp  eax, CANARY_VAL
    je   cf_ra
    or   ecx, 1
cf_ra:
    cmp  DWORD PTR [frame + RET_OFF], RET_ADDR
    je   cf_done
    or   ecx, 2
cf_done:
    mov  eax, ecx
    ret
CheckFrame ENDP

; ------------------------------------------------------------
; ValidateInput: ESI = input. EAX: 0 ok, 1 empty, 2 bad char, 3 too long
; ------------------------------------------------------------
ValidateInput PROC
    xor  ecx, ecx
    cmp  BYTE PTR [esi], 0
    je   vi_empty
vi_loop:
    mov  al, [esi + ecx]
    cmp  al, 0
    je   vi_ok
    cmp  ecx, MAX_INPUT
    jae  vi_toolong
    test al, 80h               ; AND mask: non-ASCII?
    jnz  vi_bad
    cmp  al, 20h
    jb   vi_bad
    cmp  al, 7Eh
    ja   vi_bad
    inc  ecx
    jmp  vi_loop
vi_ok:
    xor  eax, eax
    ret
vi_empty:
    mov  eax, 1
    ret
vi_bad:
    mov  eax, 2
    ret
vi_toolong:
    mov  eax, 3
    ret
ValidateInput ENDP

; ------------------------------------------------------------
; StrLen: ESI = string -> EAX = length
; ------------------------------------------------------------
StrLen PROC
    xor  eax, eax
sl_loop:
    cmp  BYTE PTR [esi + eax], 0
    je   sl_done
    inc  eax
    jmp  sl_loop
sl_done:
    ret
StrLen ENDP

END main