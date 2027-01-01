using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Threading;

// Observe only the job the supervisor created. No OpenProcess on a
// different account, no command line access and no privilege changes.
public static class ProcessWitness
{
    [DllImport("kernel32.dll", SetLastError=true)]
    static extern bool QueryInformationJobObject(IntPtr job, int kind, [Out] byte[] data, int size, out uint used);

    public static int[] Members(IntPtr job)
    {
        if (job == IntPtr.Zero || IntPtr.Size != 8) throw new InvalidOperationException("Missing x64 guard.");
        byte[] data = new byte[8 + 8 * 256];
        uint used;
        if (!QueryInformationJobObject(job, 3, data, data.Length, out used))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        uint count = BitConverter.ToUInt32(data, 4);
        if (count != BitConverter.ToUInt32(data, 0) || count > 256 || used < 8 + 8 * count)
            throw new InvalidOperationException("Incomplete job observation.");
        int[] ids = new int[count];
        for (int i = 0; i < count; i++)
        {
            ids[i] = checked((int) BitConverter.ToUInt64(data, 8 + 8*i));
            if (ids[i] <= 0) throw new InvalidOperationException("Invalid process.");
        }
        return ids;
    }

    public static void RequireGone(IntPtr job, int pid)
    {
        var timer = Stopwatch.StartNew();
        while (Array.IndexOf(Members(job), pid) >= 0)
        {
            if (timer.ElapsedMilliseconds >= 5000) throw new TimeoutException("Process still present.");
            Thread.Sleep(25);
        }
    }
}
