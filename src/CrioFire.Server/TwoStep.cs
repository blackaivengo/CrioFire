using System.Security.Cryptography;

namespace CrioFire.Server;

/// <summary>
/// The second step of signing in: the six digits an authenticator app shows (TOTP, RFC 6238, with the
/// values every such app uses: SHA-1, 30 seconds).
/// </summary>
public static class TwoStep
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private const int Seconds = 30;

    /// <summary>A new secret, as text to type into the app (base32).</summary>
    public static string NewSecret()
    {
        var bytes = RandomNumberGenerator.GetBytes(20);
        var text = new System.Text.StringBuilder(32);
        int buffer = 0, bits = 0;
        foreach (var b in bytes)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                bits -= 5;
                text.Append(Alphabet[(buffer >> bits) & 31]);
            }
        }

        return text.ToString();
    }

    /// <summary>For the app's "open this link" way in.</summary>
    public static string Link(string secret, string name, string server) =>
        $"otpauth://totp/{Uri.EscapeDataString($"CrioFire Server ({server}):{name}")}?secret={secret}&issuer={Uri.EscapeDataString($"CrioFire Server ({server})")}";

    /// <summary>
    /// Which 30 seconds the code belongs to: now, or just before or after for a clock that is a little
    /// off. Null when it is wrong, or not newer than the last one used: a code works once.
    /// </summary>
    public static long? Check(string secret, string? code, DateTime nowUtc, long lastStep = 0)
    {
        var digits = (code ?? string.Empty).Replace(" ", string.Empty, StringComparison.Ordinal);
        if (digits.Length != 6 || !digits.All(char.IsAsciiDigit))
        {
            return null;
        }

        var key = Decode(secret);
        var now = (long)(nowUtc - DateTime.UnixEpoch).TotalSeconds / Seconds;
        long? found = null;
        for (var step = now - 1; step <= now + 1; step++)
        {
            var right = CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(Code(key, step)), System.Text.Encoding.ASCII.GetBytes(digits));
            found = right && step > lastStep ? step : found;
        }

        return found;
    }

    /// <summary>The code for a moment; for tests.</summary>
    internal static string CodeAt(string secret, DateTime utc) => Code(Decode(secret), (long)(utc - DateTime.UnixEpoch).TotalSeconds / Seconds);

    private static string Code(byte[] key, long step)
    {
        Span<byte> message = stackalloc byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(message, step);
#pragma warning disable CA5350 // What RFC 6238 says and authenticator apps expect; a keyed hash, which SHA-1's weakness does not touch.
        var hash = HMACSHA1.HashData(key, message);
#pragma warning restore CA5350
        var number = System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(hash.AsSpan(hash[^1] & 15)) & 0x7FFFFFFF;
        return (number % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    private static byte[] Decode(string secret)
    {
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in secret)
        {
            buffer = ((buffer << 5) | Math.Max(0, Alphabet.IndexOf(char.ToUpperInvariant(c), StringComparison.Ordinal))) & 0xFFFF;
            bits += 5;
            if (bits >= 8)
            {
                bits -= 8;
                bytes.Add((byte)(buffer >> bits));
            }
        }

        return [.. bytes];
    }
}
