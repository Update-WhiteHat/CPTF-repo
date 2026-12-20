# Dump a COM typelib registered for 32-bit clients (introspection only).
# Resolves CLSID -> TypeLib key -> LoadRegTypeLib, enumerates type infos and
# methods: name, guid (interface IID), dispatch id, vtable index, invkind.
# Emits single-line JSON on stdout. No invocation, no payloads.

param(
    [Parameter(Mandatory=$true)][string]$Clsid
)

$ErrorActionPreference = "Stop"
# debug: verify the CLSID key is visible from the 32-bit view
try {
    $dbg = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry32).OpenSubKey("SOFTWARE\Classes\CLSID\" + $Clsid)
    [Console]::Error.WriteLine("debug: key_null=" + ($null -eq $dbg) + " subkeys=" + $(if ($dbg) { ($dbg.GetSubKeyNames() -join ",") } else { "-none-" }))
    if ($dbg) { $dbg.Close() }
} catch {
    [Console]::Error.WriteLine("debug: exc=" + $_.Exception.Message)
}

$cs = @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using Microsoft.Win32;

public class TlbDump {
    [DllImport("ole32.dll", CharSet = CharSet.Unicode)]
    static extern int CLSIDFromString(string sz, out Guid guid);

    [DllImport("oleaut32.dll", CharSet = CharSet.Unicode)]
    static extern int LoadRegTypeLib(ref Guid g, short maj, short min, int lcid, out ITypeLib tlb);

    static string J(string s) { return s == null ? "" : s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\n", " ").Replace("\r", " "); }

    static string FindTypeLibForClsid(string clsidS) {
        // CLSID key: TypeLib guid is the default value of the TypeLib subkey,
        // version is the default value of the Version value.
        RegistryKey k = null;
        string guid;
        try {
            k = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32)
                    .OpenSubKey("SOFTWARE\\Classes\\CLSID\\" + clsidS.Trim());
            if (k == null) return null;
            using (RegistryKey tl = k.OpenSubKey("TypeLib")) {
                if (tl == null) return null;
                object gv = tl.GetValue(null);   // default value of the TypeLib subkey = typelib guid
                if (gv == null) return null;
                guid = gv.ToString().Trim();
            }
            if (!guid.StartsWith("{")) return null;
            object ver = k.GetValue("Version");
            string[] parts = ver == null ? new string[] { "1", "0" } : ver.ToString().Split('.');
            return guid + "|" + parts[0] + "|" + (parts.Length > 1 ? parts[1] : "0");
        } finally {
            if (k != null) k.Close();
        }
    }

    public static string Dump(string clsidS, string guidS, string majS, string minS) {
        var outp = new List<string>();
        string resolved = null;
        if (!String.IsNullOrEmpty(guidS)) resolved = guidS + "|" + majS + "|" + minS;
        else resolved = FindTypeLibForClsid(clsidS);
        if (resolved == null) {
            return "{\"ok\":false,\"error\":\"no TypeLib registration under CLSID; pass --guid/--major/--minor\"}";
        }
        var seg = resolved.Split('|');
        Guid g;
        int hr = CLSIDFromString(seg[0], out g);
        if (hr != 0) return "{\"ok\":false,\"error\":\"typelib guid parse hr=0x" + hr.ToString("X8") + "\"}";
        short maj, min;
        short.TryParse(seg[1], out maj);
        short.TryParse(seg[2], out min);
        outp.Add("\"typelib\":\"" + J(seg[0]) + "\"");
        outp.Add("\"version\":\"" + maj + "." + min + "\"");
        ITypeLib tlb;
        hr = LoadRegTypeLib(ref g, maj, min, 0x409, out tlb);
        if (hr != 0) return "{" + String.Join(",", outp.ToArray()) + ",\"ok\":false,\"error\":\"LoadRegTypeLib hr=0x" + hr.ToString("X8") + "\"}";
        int n = tlb.GetTypeInfoCount();
        outp.Add("\"count\":" + n);
        var infos = new List<string>();
        for (int i = 0; i < n; i++) {
            ITypeInfo ti;
            try { tlb.GetTypeInfo(i, out ti); } catch { continue; }
            string name, docStr, helpFile; int ctx;
            try { tlb.GetDocumentation(i, out name, out docStr, out ctx, out helpFile); } catch { name = "?"; }
            IntPtr pAttr;
            try { ti.GetTypeAttr(out pAttr); } catch { continue; }
            System.Runtime.InteropServices.ComTypes.TYPEATTR attr = (System.Runtime.InteropServices.ComTypes.TYPEATTR)Marshal.PtrToStructure(pAttr, typeof(System.Runtime.InteropServices.ComTypes.TYPEATTR));
            var t = new List<string>();
            t.Add("\"kind\":\"" + attr.typekind + "\"");   // 3=coclass 4=interface 5=dispatch
            t.Add("\"name\":\"" + J(name) + "\"");
            t.Add("\"guid\":\"" + attr.guid.ToString() + "\"");
            t.Add("\"cFuncs\":" + attr.cFuncs);
            var ms = new List<string>();
            for (int f = 0; f < attr.cFuncs; f++) {
                IntPtr pFd;
                try { ti.GetFuncDesc(f, out pFd); } catch { continue; }
                System.Runtime.InteropServices.ComTypes.FUNCDESC fd = (System.Runtime.InteropServices.ComTypes.FUNCDESC)Marshal.PtrToStructure(pFd, typeof(System.Runtime.InteropServices.ComTypes.FUNCDESC));
                string[] names = new string[fd.cParams + 1];
                int got;
                try { ti.GetNames(fd.memid, names, names.Length, out got); } catch { got = 0; }
                string mname = got > 0 ? names[0] : "?";
                var pnames = new List<string>();
                for (int ni = 1; ni < got; ni++) pnames.Add(names[ni] ?? "");
                string pnamesJson = "[" + String.Join(",", pnames.ConvertAll(x => "\"" + J(x) + "\"").ToArray()) + "]";
                int vtIdx = (fd.funckind == System.Runtime.InteropServices.ComTypes.FUNCKIND.FUNC_VIRTUAL || fd.funckind == System.Runtime.InteropServices.ComTypes.FUNCKIND.FUNC_PUREVIRTUAL) ? fd.oVft / IntPtr.Size : -1;
                // dispinterface/dual: GetFuncDesc order is the vtable order (IUnknown 0-2, IDispatch 3-6, then custom)
                int derivedVt = vtIdx >= 0 ? vtIdx : f;
                var one = new List<string>();
                one.Add("\"name\":\"" + J(mname) + "\"");
                one.Add("\"memid\":" + fd.memid);
                one.Add("\"func_index\":" + f);
                one.Add("\"vtable_index\":" + vtIdx);
                one.Add("\"derived_vtable\":" + derivedVt);
                one.Add("\"invkind\":" + (int)fd.invkind);
                one.Add("\"funckind\":" + (int)fd.funckind);
                one.Add("\"cParams\":" + fd.cParams);
                one.Add("\"param_names\":" + pnamesJson);
                var pvts = new List<string>();
                var pflags = new List<string>();
                try {
                    int stride = Marshal.SizeOf(typeof(System.Runtime.InteropServices.ComTypes.ELEMDESC));
                    for (int pi = 0; pi < fd.cParams; pi++) {
                        IntPtr pElem = new IntPtr(fd.lprgelemdescParam.ToInt64() + pi * stride);
                        var ed = (System.Runtime.InteropServices.ComTypes.ELEMDESC)Marshal.PtrToStructure(pElem, typeof(System.Runtime.InteropServices.ComTypes.ELEMDESC));
                        short vt = ed.tdesc.vt;
                        if (vt == 26 && ed.tdesc.lpValue != IntPtr.Zero) {
                            var inner = (System.Runtime.InteropServices.ComTypes.TYPEDESC)Marshal.PtrToStructure(ed.tdesc.lpValue, typeof(System.Runtime.InteropServices.ComTypes.TYPEDESC));
                            pvts.Add("ptr:" + inner.vt);
                        } else {
                            pvts.Add(vt.ToString());
                        }
                        try { pflags.Add(((int)ed.desc.paramdesc.wParamFlags).ToString()); }
                        catch { pflags.Add("0"); }
                    }
                } catch {}
                one.Add("\"param_vts\":[" + String.Join(",", pvts.ConvertAll(x => "\"" + x + "\"").ToArray()) + "]");
                one.Add("\"param_flags\":[" + String.Join(",", pflags.ConvertAll(x => "\"" + x + "\"").ToArray()) + "]");
                ms.Add("{" + String.Join(",", one.ToArray()) + "}");
                ti.ReleaseFuncDesc(pFd);
            }
            t.Add("\"methods\":[" + String.Join(",", ms.ToArray()) + "]");
            infos.Add("{" + String.Join(",", t.ToArray()) + "}");
            ti.ReleaseTypeAttr(pAttr);
        }
        outp.Add("\"typeinfos\":[" + String.Join(",", infos.ToArray()) + "]");
        outp.Add("\"ok\":true");
        return "{" + String.Join(",", outp.ToArray()) + "}";
    }
}
"@

Add-Type -TypeDefinition $cs -Language CSharp
[Console]::Out.Write([TlbDump]::Dump($Clsid, "", "", ""))
