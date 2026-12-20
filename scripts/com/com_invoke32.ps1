# COM local-server vtable probe for 32-bit clients (powershell host).
# Signature matches typical Create*Process methods on local COM services:
#   HRESULT Method(this, DWORD pid, BSTR exe, BSTR params, BSTR env, DWORD flags)
# First pid == 0 is replaced with the explorer PID (session owner).
# Emits a single-line JSON object on stdout.

param(
    [Parameter(Mandatory=$true)][string]$Clsid,
    [Parameter(Mandatory=$true)][string]$Iid,
    [Parameter(Mandatory=$true)][int]$MethodIndex,
    [string]$Arg = "",
    [string]$Params = "",
    [string]$EnvStr = "",
    [int]$ProcessId = 0,
    [int]$Flags = 0,
    [int]$Wait = 3
)

$ErrorActionPreference = "Stop"

$cs = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

public class ComProbe32 {
    [DllImport("ole32.dll")] static extern int CoInitializeEx(IntPtr pv, uint coInit);
    [DllImport("ole32.dll")] static extern void CoUninitialize();
    [DllImport("ole32.dll", CharSet = CharSet.Unicode)] static extern int CLSIDFromString(string sz, out Guid guid);
    [DllImport("ole32.dll")] static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint ctx, ref Guid iid, out IntPtr ppv);
    [DllImport("oleaut32.dll", CharSet = CharSet.Unicode)] static extern IntPtr SysAllocString(string s);
    [DllImport("oleaut32.dll")] static extern void SysFreeString(IntPtr bstr);

    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate int CreateProc(IntPtr self, uint pid, IntPtr exe, IntPtr args, IntPtr env, uint flags);
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    public delegate uint ReleaseCall(IntPtr self);

    const uint CLSCTX_LOCAL_SERVER = 0x4;
    const uint CLSCTX_ALL = 0x17;
    const uint COINIT_APARTMENTTHREADED = 0x2;

    static Dictionary<int, string> Snapshot() {
        var map = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses()) {
            try { map[p.Id] = p.ProcessName; } catch {}
        }
        return map;
    }

    static int ExplorerPid() {
        foreach (var p in Process.GetProcessesByName("explorer")) {
            try { return p.Id; } catch {}
        }
        return 0;
    }

    static string J(string s) { return s == null ? "" : s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", " ").Replace("\r", " "); }

    public static string Run(string clsidS, string iidS, int methodIndex, string exe, string args, string env, int pid, int flags, int wait) {
        var r = new List<string>();
        Func<string, string, string> kv = (k, v) => "\"" + k + "\":" + v;
        r.Add(kv("clsid", "\"" + J(clsidS) + "\""));
        r.Add(kv("iid", "\"" + J(iidS) + "\""));
        r.Add(kv("method_index", methodIndex.ToString()));
        r.Add(kv("exe", "\"" + J(exe) + "\""));
        r.Add(kv("params", "\"" + J(args) + "\""));
        r.Add(kv("client_bitness", (IntPtr.Size * 8).ToString()));
        if (methodIndex < 3) {
            return "{" + String.Join(",", r.ToArray()) + "," + kv("ok", "false") + "," + kv("error", "\"method_index must be >=3 (0-2 are IUnknown)\"") + "}";
        }
        int explorer = ExplorerPid();
        uint usePid;
        string pidSource;
        int selfPid = 0;
        try { selfPid = Process.GetCurrentProcess().Id; } catch {}
        if (pid > 0) { usePid = (uint)pid; pidSource = "explicit"; }
        else if (pid == -2) { usePid = (uint)selfPid; pidSource = "self"; }
        else if (pid < 0) { usePid = (uint)explorer; pidSource = "explorer"; }
        else { usePid = 0; pidSource = "literal_zero"; }
        r.Add(kv("explorer_pid", explorer.ToString()));
        r.Add(kv("self_pid", selfPid.ToString()));
        r.Add(kv("resolved_pid", usePid.ToString()));
        r.Add(kv("pid_source", "\"" + pidSource + "\""));
        var before = Snapshot();
        int hrInit = CoInitializeEx(IntPtr.Zero, COINIT_APARTMENTTHREADED);
        bool changedMode = (hrInit == unchecked((int)0x80010106));
        IntPtr bExe = IntPtr.Zero, bArgs = IntPtr.Zero, bEnv = IntPtr.Zero;
        try {
            Guid clsid, iid;
            int hr = CLSIDFromString(clsidS.Trim(), out clsid);
            if (hr != 0) return "{" + String.Join(",", r.ToArray()) + "," + kv("ok", "false") + "," + kv("error", "\"CLSID parse hr=0x" + hr.ToString("X8") + "\"") + "}";
            hr = CLSIDFromString(iidS.Trim(), out iid);
            if (hr != 0) return "{" + String.Join(",", r.ToArray()) + "," + kv("ok", "false") + "," + kv("error", "\"IID parse hr=0x" + hr.ToString("X8") + "\"") + "}";

            IntPtr ppv;
            hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER, ref iid, out ppv);
            if (hr != 0) {
                r.Add(kv("cocreate_localserver_hr", "\"0x" + hr.ToString("X8") + "\""));
                hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_ALL, ref iid, out ppv);
            }
            if (hr != 0) {
                r.Add(kv("ok", "false"));
                r.Add(kv("error", "\"CoCreateInstance hr=0x" + hr.ToString("X8") + "\""));
                return "{" + String.Join(",", r.ToArray()) + "}";
            }
            r.Add(kv("instance_ok", "true"));

            IntPtr vtbl = Marshal.ReadIntPtr(ppv);
            IntPtr fnPtr = Marshal.ReadIntPtr(vtbl, methodIndex * IntPtr.Size);
            if (fnPtr == IntPtr.Zero) {
                r.Add(kv("ok", "false"));
                r.Add(kv("error", "\"vtable slot empty\""));
                return "{" + String.Join(",", r.ToArray()) + "}";
            }
            var fn = (CreateProc)Marshal.GetDelegateForFunctionPointer(fnPtr, typeof(CreateProc));
            bExe = SysAllocString(exe ?? "");
            bArgs = SysAllocString(args ?? "");
            bEnv = SysAllocString(env ?? "");
            var sw = Stopwatch.StartNew();
            int callHr;
            string callErr = null;
            try { callHr = fn(ppv, usePid, bExe, bArgs, bEnv, (uint)flags); }
            catch (Exception ex) { callHr = -1; callErr = ex.Message; }
            sw.Stop();
            r.Add(kv("call_hr", callErr == null ? "\"0x" + callHr.ToString("X8") + "\"" : "null"));
            r.Add(kv("call_ok", callErr == null && callHr >= 0 ? "true" : "false"));
            if (callErr != null) r.Add(kv("call_error", "\"" + J(callErr) + "\""));
            r.Add(kv("call_seconds", Math.Round(sw.Elapsed.TotalSeconds, 2).ToString(System.Globalization.CultureInfo.InvariantCulture)));

            try {
                var rel = (ReleaseCall)Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(vtbl, 2 * IntPtr.Size), typeof(ReleaseCall));
                rel(ppv);
            } catch {}
        } catch (Exception ex) {
            r.Add(kv("ok", "false"));
            r.Add(kv("error", "\"" + J(ex.Message) + "\""));
            return "{" + String.Join(",", r.ToArray()) + "}";
        } finally {
            if (bExe != IntPtr.Zero) SysFreeString(bExe);
            if (bArgs != IntPtr.Zero) SysFreeString(bArgs);
            if (bEnv != IntPtr.Zero) SysFreeString(bEnv);
            if (!changedMode) { try { CoUninitialize(); } catch {} }
        }

        System.Threading.Thread.Sleep(Math.Max(0, wait) * 1000);
        var after = Snapshot();
        var newProcs = new List<string>();
        foreach (var kvp in after) {
            if (!before.ContainsKey(kvp.Key)) {
                newProcs.Add("{\"pid\":" + kvp.Key.ToString() + ",\"name\":\"" + J(kvp.Value) + "\"}");
            }
        }
        r.Add(kv("new_processes", "[" + String.Join(",", newProcs.ToArray()) + "]"));
        var spawned = new List<string>();
        foreach (var kvp in after) {
            if (before.ContainsKey(kvp.Key)) continue;
            string n = (kvp.Value ?? "").ToLowerInvariant();
            if (n == "powershell" || n == "pwsh" || n == "conhost" || n == "csc" || n == "cvtres"
                || n == "mousocoreworker" || n == "msedge" || n == "searchhost"
                || n == "runtimebroker" || n == "dllhost" || n == "svchost"
                || n == "pcaspac" || n == "smartscreen") continue;
            spawned.Add("{\"pid\":" + kvp.Key.ToString() + ",\"name\":\"" + J(kvp.Value) + "\"}");
        }
        r.Add(kv("spawned_processes", "[" + String.Join(",", spawned.ToArray()) + "]"));
        r.Add(kv("ok", (r.Exists(x => x.Contains("\"call_ok\":true")) || spawned.Count > 0) ? "true" : "false"));
        return "{" + String.Join(",", r.ToArray()) + "}";
    }
}
"@

Add-Type -TypeDefinition $cs -Language CSharp
[Console]::Out.Write([ComProbe32]::Run($Clsid, $Iid, $MethodIndex, $Arg, $Params, $EnvStr, $ProcessId, $Flags, $Wait))
