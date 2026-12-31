// Local-only primitives for the Step 1 installer. Compile with Windows PowerShell 5.1.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

public static class Boundary
{
    // The parent deny propagates unless inheritance stops or an explicit allow wins.
    // Inspect metadata only, including files. Never traverse a junction.
    public static string[] Inventory(string root)
    {
        var result = new List<string>();
        var stack = new Stack<FileSystemInfo>();
        stack.Push(new DirectoryInfo(root));
        while (stack.Count != 0) {
            FileSystemInfo p = stack.Pop();
            if ((p.Attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Linked path in protected tree. No link traversal allowed.");
            DirectoryInfo dir = p as DirectoryInfo;
            FileSystemSecurity acl = dir != null
                ? (FileSystemSecurity)dir.GetAccessControl(AccessControlSections.Access)
                : ((FileInfo)p).GetAccessControl(AccessControlSections.Access);
            if (!acl.AreAccessRulesCanonical) throw new IOException("Non-canonical permissions.");
            bool boundary = (p.FullName == root || acl.AreAccessRulesProtected);
            foreach (FileSystemAccessRule rule in acl.GetAccessRules(true, false, typeof(SecurityIdentifier))) {
                if (rule.AccessControlType == AccessControlType.Allow) boundary = true;
            }
            if (boundary) result.Add(p.FullName);
            if (dir != null)
                foreach (FileSystemInfo item in dir.EnumerateFileSystemInfos()) stack.Push(item);
        }
        return result.ToArray();
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Attributes {
        public int Length;
        public IntPtr Root, Name;
        public uint Flags;
        public IntPtr Security, Quality;
    }
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct Right {
        public ushort Length, Capacity;
        public IntPtr Buffer;
    }
    [DllImport("advapi32.dll")] static extern uint LsaOpenPolicy(
        IntPtr system, ref Attributes attrs, uint access, out IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaClose(IntPtr handle);
    [DllImport("advapi32.dll")] static extern uint LsaNtStatusToWinError(uint result);
    [DllImport("advapi32.dll")] static extern uint LsaAddAccountRights(
        IntPtr handle, byte[] sid, Right[] list, uint count);
    [DllImport("advapi32.dll")] static extern uint LsaRemoveAccountRights(
        IntPtr handle, byte[] sid, byte all, Right[] list, uint count);

    static void Check(uint status)
    {
        if (status != 0) throw new Win32Exception((int)LsaNtStatusToWinError(status));
    }

    public static void LocalOnly(SecurityIdentifier identity, bool install)
    {
        byte[] sid = new byte[identity.BinaryLength];
        identity.GetBinaryForm(sid, 0);
        IntPtr policy;
        var attrs = new Attributes();
        attrs.Length = Marshal.SizeOf(attrs);
        Check(LsaOpenPolicy(IntPtr.Zero, ref attrs, 0x810, out policy));
        string[] names = {"SeDenyNetworkLogonRight", "SeDenyRemoteInteractiveLogonRight"};
        var rights = new Right[names.Length];
        try {
            for (int i = 0; i < names.Length; i++) {
                rights[i].Buffer = Marshal.StringToHGlobalUni(names[i]);
                rights[i].Length = (ushort)(names[i].Length * 2);
                rights[i].Capacity = (ushort)(rights[i].Length + 2);
            }
            if (install) Check(LsaAddAccountRights(policy, sid, rights, 2));
            else {
                uint status = LsaRemoveAccountRights(policy, sid, 0, rights, 2);
                if (status != 0xc0000034) Check(status); // already absent
            }
        }
        finally {
            foreach (Right item in rights) Marshal.FreeHGlobal(item.Buffer);
            LsaClose(policy);
        }
    }

    // Closing the job terminates the probe and descendants, including on host exit.
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateJobObject(
        IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(
        IntPtr job, int type, byte[] settings, int length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(
        IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);

    public static IntPtr CreateGuard()
    {
        if (IntPtr.Size != 8) throw new InvalidOperationException("Run on x64 Windows.");
        IntPtr job = CreateJobObject(IntPtr.Zero, null);
        if (job == IntPtr.Zero) throw new Win32Exception();
        // x64 JOBOBJECT_EXTENDED_LIMIT_INFORMATION, LimitFlags = KILL_ON_JOB_CLOSE.
        byte[] settings = new byte[144];
        BitConverter.GetBytes(0x2000).CopyTo(settings, 16);
        if (!SetInformationJobObject(job, 9, settings, settings.Length)) {
            var error = new Win32Exception();
            CloseHandle(job);
            throw error;
        }
        return job;
    }
    public static void Join(IntPtr job, Process child)
    {
        if (!AssignProcessToJobObject(job, child.Handle)) throw new Win32Exception();
    }
    public static void Stop(IntPtr job) { CloseHandle(job); }
}
