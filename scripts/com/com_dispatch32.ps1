# COM local-server IDispatch probe (32-bit powershell host).
# Uses IDispatch.GetIDsOfNames + Invoke with explicit VARIANT vt from TypeLib.
# First integer arg == 0 is replaced with explorer PID. COM server process
# itself is not counted as spawn evidence. Emits one JSON object on stdout.

param(
    [Parameter(Mandatory=$true)][string]$Clsid,
    [string]$Method = "",
    [string]$ArgsList = "",
    [string]$ParamVts = "",
    [int]$DispId = 0,
    [int]$Wait = 3
)

$ErrorActionPreference = "Stop"

$cs = @"
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;

public class ComDispatch32 {
    [DllImport("ole32.dll", CharSet = CharSet.Unicode)]
    static extern int CLSIDFromString(string sz, out Guid guid);
    [DllImport("ole32.dll")]
    static extern int CoCreateInstance(ref Guid clsid, IntPtr outer, uint ctx, ref Guid iid, out IntPtr ppv);
    [DllImport("ole32.dll")]
    static extern int CoInitializeEx(IntPtr pv, uint coInit);
    [DllImport("ole32.dll")]
    static extern void CoUninitialize();
    [DllImport("oleaut32.dll", CharSet = CharSet.Unicode)]
    static extern IntPtr SysAllocString(string s);
    [DllImport("oleaut32.dll")]
    static extern void SysFreeString(IntPtr bstr);
    [DllImport("oleaut32.dll")]
    static extern void VariantInit(IntPtr pvarg);
    [DllImport("oleaut32.dll")]
    static extern int VariantClear(IntPtr pvarg);

    [ComImport, Guid("00020400-0000-0000-C000-000000000046"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IDispatchN {
        [PreserveSig] int GetTypeInfoCount(out uint pctinfo);
        [PreserveSig] int GetTypeInfo(uint iTInfo, uint lcid, out IntPtr ppTInfo);
        [PreserveSig] int GetIDsOfNames(ref Guid riid, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.LPWStr)] string[] rgszNames, int cNames, uint lcid, [Out] int[] rgDispId);
        [PreserveSig] int Invoke(int dispIdMember, ref Guid riid, uint lcid, ushort wFlags, ref DISPPARAMS pDispParams, IntPtr pVarResult, IntPtr pExcepInfo, IntPtr puArgErr);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct DISPPARAMS {
        public IntPtr rgvarg;
        public IntPtr rgdispidNamedArgs;
        public uint cArgs;
        public uint cNamedArgs;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct EXCEPINFO {
        public ushort wCode;
        public ushort wReserved;
        public IntPtr bstrSource;
        public IntPtr bstrDescription;
        public IntPtr bstrHelpFile;
        public uint dwHelpContext;
        public IntPtr pvReserved;
        public IntPtr pfnDeferredFillIn;
        public int scode;
    }

    const uint CLSCTX_LOCAL_SERVER = 0x4;
    const uint CLSCTX_ALL = 0x17;
    const uint COINIT_APARTMENTTHREADED = 0x2;
    const ushort DISPATCH_METHOD = 1;
    const ushort DISPATCH_PROPERTYGET = 2;
    static Guid IID_IDISPATCH = new Guid("00020400-0000-0000-C000-000000000046");
    static Guid IID_NULL = Guid.Empty;
    static int VariantSize = IntPtr.Size == 8 ? 24 : 16;

    static string J(string s) {
        if (s == null) return "";
        return s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", " ").Replace("\r", " ");
    }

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

    static bool NoiseName(string name) {
        if (string.IsNullOrEmpty(name)) return true;
        string n = name.ToLowerInvariant();
        return n == "powershell" || n == "pwsh" || n == "conhost" || n == "csc" || n == "cvtres"
            || n == "baidupinyincore" || n.StartsWith("baidu");
    }

    static ushort ParseVt(string raw) {
        if (string.IsNullOrEmpty(raw)) return 0;
        string s = raw.Trim().ToLowerInvariant();
        if (s.StartsWith("ptr:")) s = s.Substring(4);
        ushort n;
        if (ushort.TryParse(s, out n)) return n;
        return 0;
    }

    static void WriteVariant(IntPtr slot, ushort vt, string raw, int explorer, bool firstInt) {
        VariantInit(slot);
        Marshal.WriteInt16(slot, 0, (short)vt);
        if (vt == 19 || vt == 23) {
            uint u;
            if (!uint.TryParse(raw, out u)) u = 0;
            if (firstInt && u == 0 && explorer != 0) u = (uint)explorer;
            Marshal.WriteInt32(slot, 8, unchecked((int)u));
        } else if (vt == 3 || vt == 22) {
            int n;
            if (!int.TryParse(raw, out n)) n = 0;
            if (firstInt && n == 0 && explorer != 0) n = explorer;
            Marshal.WriteInt32(slot, 8, n);
        } else {
            Marshal.WriteInt16(slot, 0, 8); // VT_BSTR
            IntPtr b = SysAllocString(raw ?? "");
            Marshal.WriteIntPtr(slot, 8, b);
        }
    }

    public static string Run(string clsidS, string method, string argsList, string paramVts, int dispIdHint, int wait) {
        var r = new List<string>();
        r.Add("\"clsid\":\"" + J(clsidS) + "\"");
        r.Add("\"method\":\"" + J(method) + "\"");
        r.Add("\"args\":\"" + J(argsList) + "\"");
        r.Add("\"param_vts\":\"" + J(paramVts) + "\"");
        r.Add("\"client_bitness\":" + (IntPtr.Size * 8));
        int explorer = ExplorerPid();
        r.Add("\"explorer_pid\":" + explorer);
        var before = Snapshot();
        int hrInit = CoInitializeEx(IntPtr.Zero, COINIT_APARTMENTTHREADED);
        bool changedMode = (hrInit == unchecked((int)0x80010106));
        IntPtr rgvarg = IntPtr.Zero;
        int nArgs = 0;
        try {
            Guid clsid;
            int hr = CLSIDFromString(clsidS.Trim(), out clsid);
            if (hr != 0) {
                r.Add("\"ok\":false");
                r.Add("\"error\":\"CLSID parse hr=0x" + hr.ToString("X8") + "\"");
                return "{" + String.Join(",", r.ToArray()) + "}";
            }
            IntPtr ppv;
            hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_LOCAL_SERVER, ref IID_IDISPATCH, out ppv);
            if (hr != 0) {
                r.Add("\"cocreate_localserver_hr\":\"0x" + hr.ToString("X8") + "\"");
                hr = CoCreateInstance(ref clsid, IntPtr.Zero, CLSCTX_ALL, ref IID_IDISPATCH, out ppv);
            }
            if (hr != 0) {
                r.Add("\"ok\":false");
                r.Add("\"error\":\"CoCreateInstance(IDispatch) hr=0x" + hr.ToString("X8") + "\"");
                return "{" + String.Join(",", r.ToArray()) + "}";
            }
            r.Add("\"instance_ok\":true");
            object unk = Marshal.GetObjectForIUnknown(ppv);
            IDispatchN disp = (IDispatchN)unk;
            Guid iidNull = IID_NULL;
            int[] memid = new int[1];
            hr = disp.GetIDsOfNames(ref iidNull, new string[] { method }, 1, 0x409, memid);
            r.Add("\"getidsofnames_hr\":\"0x" + hr.ToString("X8") + "\"");
            r.Add("\"getidsofnames_dispid\":" + memid[0]);
            int useDisp = memid[0];
            if (hr != 0 || useDisp == 0) {
                if (dispIdHint != 0) {
                    useDisp = dispIdHint;
                    r.Add("\"dispid_source\":\"typelib_memid\"");
                    hr = 0;
                }
            } else {
                r.Add("\"dispid_source\":\"GetIDsOfNames\"");
            }
            r.Add("\"dispid\":" + useDisp);
            if (hr != 0 && useDisp == 0) {
                r.Add("\"call_ok\":false");
                r.Add("\"call_error\":\"GetIDsOfNames hr=0x" + hr.ToString("X8") + "\"");
            } else {
                string[] parts = argsList.Length == 0 ? new string[0] : argsList.Split('|');
                string[] vts = String.IsNullOrEmpty(paramVts) ? new string[0] : paramVts.Split('|');
                nArgs = parts.Length;
                var kinds = new List<string>();
                var shown = new List<string>();
                if (nArgs > 0) {
                    rgvarg = Marshal.AllocHGlobal(VariantSize * nArgs);
                    for (int i = 0; i < nArgs; i++) VariantInit(new IntPtr(rgvarg.ToInt64() + i * VariantSize));
                    // IDispatch args are stored in reverse order
                    for (int i = 0; i < nArgs; i++) {
                        ushort vt = i < vts.Length ? ParseVt(vts[i]) : (ushort)0;
                        if (vt == 0) {
                            uint dummy;
                            vt = uint.TryParse(parts[i], out dummy) ? (ushort)19 : (ushort)8;
                        }
                        bool firstInt = (i == 0);
                        IntPtr slot = new IntPtr(rgvarg.ToInt64() + (nArgs - 1 - i) * VariantSize);
                        WriteVariant(slot, vt, parts[i], explorer, firstInt);
                        kinds.Add(vt.ToString());
                        if (vt == 19 || vt == 23 || vt == 3 || vt == 22) {
                            int val = Marshal.ReadInt32(slot, 8);
                            shown.Add(unchecked((uint)val).ToString());
                        } else {
                            shown.Add(parts[i]);
                        }
                    }
                }
                r.Add("\"resolved_kinds\":\"" + J(String.Join("|", kinds.ToArray())) + "\"");
                r.Add("\"resolved_args\":\"" + J(String.Join("|", shown.ToArray())) + "\"");
                DISPPARAMS dp = new DISPPARAMS();
                dp.rgvarg = rgvarg;
                dp.rgdispidNamedArgs = IntPtr.Zero;
                dp.cArgs = (uint)nArgs;
                dp.cNamedArgs = 0;
                IntPtr pArgErr = Marshal.AllocHGlobal(4);
                Marshal.WriteInt32(pArgErr, -1);
                int excepSize = Marshal.SizeOf(typeof(EXCEPINFO));
                IntPtr pExcep = Marshal.AllocHGlobal(excepSize);
                ushort[] flagSets = new ushort[] { DISPATCH_METHOD, (ushort)(DISPATCH_METHOD | DISPATCH_PROPERTYGET) };
                string[] flagNames = new string[] { "method", "method+get" };
                bool called = false;
                for (int fi = 0; fi < flagSets.Length && !called; fi++) {
                    Marshal.WriteInt32(pArgErr, -1);
                    for (int z = 0; z < excepSize; z++) Marshal.WriteByte(pExcep, z, 0);
                    try {
                        hr = disp.Invoke(useDisp, ref iidNull, 0x409, flagSets[fi], ref dp, IntPtr.Zero, pExcep, pArgErr);
                    } catch (Exception ex) {
                        r.Add("\"invoke_" + flagNames[fi].Replace("+", "_") + "_crash\":\"" + J(ex.Message) + "\"");
                        hr = unchecked((int)0x80004005);
                    }
                    if (hr >= 0) {
                        r.Add("\"call_ok\":true");
                        r.Add("\"call_hr\":\"0x" + hr.ToString("X8") + "\"");
                        r.Add("\"call_flags\":\"" + flagNames[fi] + "\"");
                        called = true;
                    } else {
                        r.Add("\"invoke_" + flagNames[fi].Replace("+", "_") + "_hr\":\"0x" + hr.ToString("X8") + "\"");
                        r.Add("\"invoke_" + flagNames[fi].Replace("+", "_") + "_argerr\":" + Marshal.ReadInt32(pArgErr));
                        try {
                            EXCEPINFO ei = (EXCEPINFO)Marshal.PtrToStructure(pExcep, typeof(EXCEPINFO));
                            r.Add("\"invoke_" + flagNames[fi].Replace("+", "_") + "_scode\":\"0x" + ei.scode.ToString("X8") + "\"");
                            if (ei.bstrDescription != IntPtr.Zero)
                                r.Add("\"invoke_" + flagNames[fi].Replace("+", "_") + "_desc\":\"" + J(Marshal.PtrToStringBSTR(ei.bstrDescription)) + "\"");
                        } catch {}
                    }
                }
                if (!called) {
                    r.Add("\"call_ok\":false");
                    r.Add("\"call_error\":\"IDispatch.Invoke hr=0x" + hr.ToString("X8") + "\"");
                    r.Add("\"call_argerr\":" + Marshal.ReadInt32(pArgErr));
                }
                Marshal.FreeHGlobal(pArgErr);
                Marshal.FreeHGlobal(pExcep);
            }
            try { Marshal.ReleaseComObject(unk); } catch {}
            try { Marshal.Release(ppv); } catch {}
        } catch (Exception ex) {
            r.Add("\"ok\":false");
            r.Add("\"error\":\"" + J(ex.Message) + "\"");
            return "{" + String.Join(",", r.ToArray()) + "}";
        } finally {
            if (rgvarg != IntPtr.Zero) {
                for (int i = 0; i < nArgs; i++) {
                    try { VariantClear(new IntPtr(rgvarg.ToInt64() + i * VariantSize)); } catch {}
                }
                Marshal.FreeHGlobal(rgvarg);
            }
            if (!changedMode) { try { CoUninitialize(); } catch {} }
        }
        System.Threading.Thread.Sleep(Math.Max(0, wait) * 1000);
        var after = Snapshot();
        var newProcs = new List<string>();
        var spawned = new List<string>();
        foreach (var kvp in after) {
            if (!before.ContainsKey(kvp.Key)) {
                newProcs.Add("{\"pid\":" + kvp.Key + ",\"name\":\"" + J(kvp.Value) + "\"}");
                if (!NoiseName(kvp.Value))
                    spawned.Add("{\"pid\":" + kvp.Key + ",\"name\":\"" + J(kvp.Value) + "\"}");
            }
        }
        r.Add("\"new_processes\":[" + String.Join(",", newProcs.ToArray()) + "]");
        r.Add("\"spawned_processes\":[" + String.Join(",", spawned.ToArray()) + "]");
        r.Add("\"ok\":" + ((r.Contains("\"call_ok\":true") || spawned.Count > 0) ? "true" : "false"));
        return "{" + String.Join(",", r.ToArray()) + "}";
    }
}
"@

Add-Type -TypeDefinition $cs -Language CSharp
[Console]::Out.Write([ComDispatch32]::Run($Clsid, $Method, $ArgsList, $ParamVts, $DispId, $Wait))
