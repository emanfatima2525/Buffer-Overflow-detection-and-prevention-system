
#include <windows.h>
#include <shellapi.h>
#include <string>
#include <sstream>
#include "SecurityEngine.h"

#pragma comment(lib, "Shell32.lib")

#define INPUT_ID 101
#define MODE_ID 102
#define RUN_ID 103
#define RESET_ID 104
#define SAFE_ID 105
#define ATTACK_ID 106

HWND hInput, hResult, hMemory, hMode;
HWND hStatus, hRisk, hLength, hProtection;
HFONT hFont = NULL;

bool protectedMode = true;

const char* INDEX_PATH =
"C:\\Users\\SMART\\Downloads\\INDEX.html";

std::string FormatText(const std::string& text)
{
    std::string formatted;

    for (char ch : text)
    {
        if (ch == '\n')
            formatted += "\r\n";
        else if (ch != '\r')
            formatted += ch;
    }

    return formatted;
}

void SetControlFont(HWND control)
{
    if (hFont)
        SendMessageA(control, WM_SETFONT,
            (WPARAM)hFont, TRUE);
}

HWND AddLabel(HWND parent, const char* text,
    int x, int y, int width, int height)
{
    HWND control = CreateWindowA(
        "STATIC", text,
        WS_VISIBLE | WS_CHILD,
        x, y, width, height,
        parent, NULL, NULL, NULL);

    SetControlFont(control);
    return control;
}

HWND AddButton(HWND parent, const char* text,
    int id, int x, int y, int width, int height)
{
    HWND control = CreateWindowA(
        "BUTTON", text,
        WS_VISIBLE | WS_CHILD | BS_PUSHBUTTON,
        x, y, width, height,
        parent, (HMENU)(INT_PTR)id, NULL, NULL);

    SetControlFont(control);
    return control;
}

void OpenIndex()
{
    ShellExecuteA(
        NULL,
        "open",
        INDEX_PATH,
        NULL,
        NULL,
        SW_SHOWNORMAL
    );
}

void RunSimulation()
{
    char input[500] = {};
    GetWindowTextA(hInput, input, 500);

    std::string userInput(input);

    SecurityEngine::AnalysisResult analysis =
        SecurityEngine::analyze(userInput, protectedMode);

    std::ostringstream report;
    std::ostringstream memory;

    report << "BUFFER OVERFLOW SECURITY ANALYSIS\n";
    report << "=================================\n\n";
    report << "PROJECT TEAM: ARIBA ALI & EMAN FATIMA\n\n";

    report << "INPUT LENGTH: "
        << analysis.inputLength << " bytes\n";

    report << "BUFFER CAPACITY: "
        << analysis.bufferCapacity << " bytes\n";

    report << "RISK LEVEL: "
        << analysis.riskLevel << " / 3\n";

    report << "SECURITY MODE: "
        << (protectedMode ? "PROTECTED MODE" : "UNSAFE DEMO MODE")
        << "\n\n";

    report << "DETECTION ENGINE\n";
    report << "----------------\n";
    report << "STATUS: " << analysis.message << "\n\n";

    switch (analysis.status)
    {
    case SecurityEngine::Status::STATUS_SAFE:
        report << "RESULT: SAFE INPUT\n";
        report << "ACTION: Input accepted.\n";
        report << "PROTECTION: ACTIVE\n";
        SetWindowTextA(hStatus, "SECURE - INPUT ACCEPTED");
        break;

    case SecurityEngine::Status::STATUS_OVERFLOW:
        report << "RESULT: BUFFER OVERFLOW DETECTED\n";
        report << "ACTION: Unsafe input blocked.\n";
        report << "PROTECTION: ACTIVE\n";
        SetWindowTextA(hStatus, "THREAT DETECTED - BLOCKED");
        break;

    case SecurityEngine::Status::STATUS_DEMO:
        report << "RESULT: SIMULATED OVERFLOW\n";
        report << "ACTION: Controlled demonstration.\n";
        SetWindowTextA(hStatus, "SIMULATION MODE");
        break;

    case SecurityEngine::Status::STATUS_EMPTY:
        report << "RESULT: EMPTY INPUT\n";
        report << "ACTION: Enter data to continue.\n";
        SetWindowTextA(hStatus, "WAITING FOR INPUT");
        break;

    case SecurityEngine::Status::STATUS_INVALID:
        report << "RESULT: INVALID INPUT\n";
        report << "ACTION: Input validation failed.\n";
        SetWindowTextA(hStatus, "INVALID INPUT");
        break;

    case SecurityEngine::Status::STATUS_REJECTED:
        report << "RESULT: INPUT REJECTED\n";
        report << "ACTION: Input exceeded allowed limits.\n";
        SetWindowTextA(hStatus, "INPUT REJECTED");
        break;
    }

    if (analysis.riskLevel >= 2)
        SetWindowTextA(hRisk, "HIGH RISK");
    else if (analysis.riskLevel == 1)
        SetWindowTextA(hRisk, "MEDIUM RISK");
    else
        SetWindowTextA(hRisk, "LOW RISK");

    std::string lengthText =
        std::to_string(analysis.inputLength) + " BYTES";

    SetWindowTextA(hLength, lengthText.c_str());

    SetWindowTextA(hProtection,
        protectedMode ? "PROTECTED MODE" : "UNSAFE DEMO MODE");

    SetWindowTextA(hResult,
        FormatText(report.str()).c_str());

    memory << "LIVE MEMORY FRAME\n";
    memory << "=================\n\n";
    memory << "BUFFER SIZE: 16 BYTES\n";
    memory << "CANARY POSITION: 15\n\n";

    for (int i = 0; i < 16; i++)
    {
        memory << "[" << i << "] ";

        if (i == 15)
            memory << "CANARY";
        else if (i < (int)userInput.length() &&
            analysis.status == SecurityEngine::Status::STATUS_SAFE)
            memory << "DATA: " << userInput[i];
        else if (i < (int)userInput.length() &&
            analysis.status == SecurityEngine::Status::STATUS_DEMO)
            memory << "SIMULATED DATA";
        else if (i < (int)userInput.length() &&
            analysis.status == SecurityEngine::Status::STATUS_OVERFLOW)
            memory << "BLOCKED";
        else
            memory << "EMPTY";

        memory << "\n";
    }

    memory << "\nCANARY: VISUAL SIMULATION\n";
    memory << "PROTECTED MEMORY: UNMODIFIED\n";

    SetWindowTextA(hMemory,
        FormatText(memory.str()).c_str());

    // Automatically open the HTML dashboard
    OpenIndex();
}

void ResetSimulation()
{
    SetWindowTextA(hInput, "");
    SetWindowTextA(hResult,
        "Security analyzer ready.\r\nEnter input and run analysis.");

    SetWindowTextA(hMemory,
        "Memory monitor ready.\r\nRun analysis to view memory.");

    SetWindowTextA(hStatus, "SYSTEM READY");
    SetWindowTextA(hRisk, "NOT ANALYZED");
    SetWindowTextA(hLength, "0 BYTES");
    SetWindowTextA(hProtection, "PROTECTED MODE");

    SendMessageA(hMode, CB_SETCURSEL, 0, 0);
    protectedMode = true;
}

LRESULT CALLBACK WindowProc(
    HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam)
{
    switch (msg)
    {
    case WM_CREATE:
    {
        hFont = CreateFontA(
            18, 0, 0, 0, FW_NORMAL,
            FALSE, FALSE, FALSE,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            DEFAULT_PITCH,
            "Segoe UI");

        AddLabel(hwnd, "BUFFER OVERFLOW",
            25, 18, 400, 38);

        AddLabel(hwnd,
            "DETECTION & PREVENTION SECURITY SYSTEM",
            27, 53, 600, 25);

        AddLabel(hwnd, "PROJECT TEAM: ARIBA ALI & EMAN FATIMA",
            27, 78, 600, 25);

        AddLabel(hwnd, "SYSTEM STATUS",
            25, 115, 180, 25);

        hStatus = AddLabel(hwnd, "SYSTEM READY",
            25, 142, 400, 30);

        AddLabel(hwnd, "RISK LEVEL",
            455, 115, 150, 25);

        hRisk = AddLabel(hwnd, "NOT ANALYZED",
            455, 142, 200, 30);

        AddLabel(hwnd, "INPUT LENGTH",
            690, 115, 150, 25);

        hLength = AddLabel(hwnd, "0 BYTES",
            690, 142, 170, 30);

        AddLabel(hwnd, "SECURITY MODE",
            25, 190, 180, 25);

        hMode = CreateWindowA(
            "COMBOBOX", "",
            WS_VISIBLE | WS_CHILD |
            CBS_DROPDOWNLIST | WS_VSCROLL,
            25, 217, 220, 120,
            hwnd, (HMENU)MODE_ID, NULL, NULL);

        SetControlFont(hMode);

        SendMessageA(hMode, CB_ADDSTRING, 0,
            (LPARAM)"Protected Mode");

        SendMessageA(hMode, CB_ADDSTRING, 0,
            (LPARAM)"Unsafe Demo Mode");

        SendMessageA(hMode, CB_SETCURSEL, 0, 0);

        AddLabel(hwnd, "TEST INPUT",
            275, 190, 180, 25);

        hInput = CreateWindowA(
            "EDIT", "",
            WS_VISIBLE | WS_CHILD | WS_BORDER |
            ES_AUTOHSCROLL,
            275, 217, 580, 32,
            hwnd, (HMENU)INPUT_ID, NULL, NULL);

        SetControlFont(hInput);

        AddButton(hwnd, "RUN SECURITY ANALYSIS",
            RUN_ID, 25, 270, 245, 40);

        AddButton(hwnd, "LOAD SAFE SAMPLE",
            SAFE_ID, 285, 270, 185, 40);

        AddButton(hwnd, "SIMULATE OVERFLOW",
            ATTACK_ID, 485, 270, 200, 40);

        AddButton(hwnd, "RESET",
            RESET_ID, 700, 270, 155, 40);

        AddLabel(hwnd, "SECURITY ANALYSIS",
            25, 335, 400, 28);

        hResult = CreateWindowA(
            "EDIT",
            "Security analyzer ready.",
            WS_VISIBLE | WS_CHILD | WS_BORDER |
            ES_MULTILINE | ES_READONLY |
            WS_VSCROLL | ES_AUTOVSCROLL,
            25, 370, 485, 280,
            hwnd, NULL, NULL, NULL);

        SetControlFont(hResult);

        AddLabel(hwnd, "LIVE MEMORY MONITOR",
            535, 335, 350, 28);

        hMemory = CreateWindowA(
            "EDIT",
            "Memory monitor ready.",
            WS_VISIBLE | WS_CHILD | WS_BORDER |
            ES_MULTILINE | ES_READONLY |
            WS_VSCROLL | ES_AUTOVSCROLL,
            535, 370, 320, 280,
            hwnd, NULL, NULL, NULL);

        SetControlFont(hMemory);

        AddLabel(hwnd, "PROTECTION ENGINE",
            25, 675, 180, 25);

        hProtection = AddLabel(hwnd,
            "PROTECTED MODE",
            210, 675, 250, 25);

        return 0;
    }

    case WM_COMMAND:
    {
        int id = LOWORD(wParam);

        if (id == RUN_ID)
        {
            protectedMode =
                (SendMessageA(hMode, CB_GETCURSEL, 0, 0) == 0);

            RunSimulation();
        }
        else if (id == RESET_ID)
        {
            ResetSimulation();
        }
        else if (id == SAFE_ID)
        {
            SetWindowTextA(hInput, "HELLO");
            SetFocus(hInput);
        }
        else if (id == ATTACK_ID)
        {
            SetWindowTextA(hInput,
                "ABCDEFGHIJKLMNOPQRSTUVWX");
            SetFocus(hInput);
        }

        return 0;
    }

    case WM_DESTROY:
        if (hFont)
            DeleteObject(hFont);

        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcA(hwnd, msg, wParam, lParam);
}

int WINAPI WinMain(
    HINSTANCE hInstance,
    HINSTANCE,
    LPSTR,
    int nCmdShow)
{
    WNDCLASSA wc = {};

    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = "BufferOverflowProfessional";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);

    RegisterClassA(&wc);

    HWND hwnd = CreateWindowA(
        "BufferOverflowProfessional",
        "BufferOverflow - Detection & Prevention System",
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT, CW_USEDEFAULT,
        920, 780,
        NULL, NULL, hInstance, NULL);

    if (!hwnd)
        return 0;

    ShowWindow(hwnd, nCmdShow);
    UpdateWindow(hwnd);

    MSG msg;

    while (GetMessageA(&msg, NULL, 0, 0) > 0)
    {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    return (int)msg.wParam;
}
