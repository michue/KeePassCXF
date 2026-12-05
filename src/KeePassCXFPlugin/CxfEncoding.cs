// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Text;

namespace KeePassCXF;

internal static class CxfEncoding
{
	private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

	internal static byte[] DecodeBase32(string value)
	{
		if (string.IsNullOrEmpty(value))
			throw new FormatException("The base32 value is empty.");

		int dataLength = value.Length;
		int paddingStart = value.IndexOf('=');
		int paddingLength = 0;
		if (paddingStart >= 0)
		{
			dataLength = paddingStart;
			paddingLength = value.Length - dataLength;
			if (value.Length % 8 != 0)
				throw new FormatException("The base32 value has invalid padding.");
			for (int i = paddingStart; i < value.Length; i++)
				if (value[i] != '=')
					throw new FormatException("The base32 value has invalid padding.");
		}

		int expectedPadding = (8 - dataLength % 8) % 8;
		int remainder = dataLength % 8;
		if ((remainder != 0 && remainder != 2 && remainder != 4 && remainder != 5 && remainder != 7)
			|| paddingLength != 0 && paddingLength != expectedPadding)
			throw new FormatException("The base32 value has invalid length.");

		var decoded = new List<byte>(dataLength * 5 / 8);
		uint buffer = 0;
		int bitsInBuffer = 0;
		for (int i = 0; i < dataLength; i++)
		{
			char c = char.ToUpperInvariant(value[i]);
			int digit = Base32Alphabet.IndexOf(c);
			if (digit < 0)
				throw new FormatException("The base32 value contains an invalid character.");

			buffer = (buffer << 5) | (uint)digit;
			bitsInBuffer += 5;
			if (bitsInBuffer >= 8)
			{
				bitsInBuffer -= 8;
				decoded.Add((byte)(buffer >> bitsInBuffer));
				buffer &= bitsInBuffer == 0 ? 0u : (1u << bitsInBuffer) - 1;
			}
		}

		if (buffer != 0)
			throw new FormatException("The base32 value has non-zero unused bits.");
		return decoded.ToArray();
	}

	internal static string EncodeBase32(byte[] value)
	{
		if (value == null) throw new ArgumentNullException(nameof(value));

		var encoded = new StringBuilder((value.Length * 8 + 4) / 5);
		uint buffer = 0;
		int bitsInBuffer = 0;
		foreach (byte b in value)
		{
			buffer = (buffer << 8) | b;
			bitsInBuffer += 8;
			while (bitsInBuffer >= 5)
			{
				bitsInBuffer -= 5;
				encoded.Append(Base32Alphabet[(int)((buffer >> bitsInBuffer) & 31)]);
			}
			buffer &= bitsInBuffer == 0 ? 0u : (1u << bitsInBuffer) - 1;
		}

		if (bitsInBuffer > 0)
			encoded.Append(Base32Alphabet[(int)((buffer << (5 - bitsInBuffer)) & 31)]);
		return encoded.ToString();
	}

	internal static byte[] DecodeHex(string value)
	{
		if (string.IsNullOrEmpty(value) || value.Length % 2 != 0)
			throw new FormatException("The hexadecimal value must contain pairs of digits.");

		var decoded = new byte[value.Length / 2];
		for (int i = 0; i < decoded.Length; i++)
		{
			int high = HexDigit(value[i * 2]);
			int low = HexDigit(value[i * 2 + 1]);
			if (high < 0 || low < 0)
				throw new FormatException("The hexadecimal value contains an invalid character.");
			decoded[i] = (byte)((high << 4) | low);
		}
		return decoded;
	}

	private static int HexDigit(char c)
	{
		if (c >= '0' && c <= '9') return c - '0';
		if (c >= 'A' && c <= 'F') return c - 'A' + 10;
		if (c >= 'a' && c <= 'f') return c - 'a' + 10;
		return -1;
	}
}
