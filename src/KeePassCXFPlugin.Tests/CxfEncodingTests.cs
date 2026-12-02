// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Text;
using KeePassCXF;
using Xunit;

namespace KeePassCXFPlugin.Tests;

public class CxfEncodingTests
{
	[Theory]
	[InlineData("f", "MY")]
	[InlineData("fo", "MZXQ")]
	[InlineData("foo", "MZXW6")]
	[InlineData("foob", "MZXW6YQ")]
	[InlineData("fooba", "MZXW6YTB")]
	[InlineData("foobar", "MZXW6YTBOI")]
	public void Base32_RoundTripsRfc4648VectorsWithoutPadding(string text, string encoded)
	{
		byte[] expected = Encoding.ASCII.GetBytes(text);

		Assert.Equal(encoded, CxfEncoding.EncodeBase32(expected));
		Assert.Equal(expected, CxfEncoding.DecodeBase32(encoded));
		Assert.Equal(expected, CxfEncoding.DecodeBase32(encoded + new string('=', (8 - encoded.Length % 8) % 8)));
	}

	[Fact]
	public void Base32_DecodesLowercaseInput()
	{
		Assert.Equal(Encoding.ASCII.GetBytes("foo"), CxfEncoding.DecodeBase32("mzxw6"));
	}

	[Theory]
	[InlineData("A")]
	[InlineData("MZXW6=")]
	[InlineData("MZXW7")]
	[InlineData("MZXW6===A")]
	public void Base32_RejectsInvalidEncoding(string encoded)
	{
		Assert.Throws<FormatException>(() => CxfEncoding.DecodeBase32(encoded));
	}

	[Fact]
	public void Hex_DecodesUpperAndLowercaseDigits()
	{
		Assert.Equal(new byte[] { 0xde, 0xad, 0xbe, 0xef }, CxfEncoding.DecodeHex("DeAdBeEf"));
	}

	[Theory]
	[InlineData("")]
	[InlineData("abc")]
	[InlineData("0x")]
	public void Hex_RejectsInvalidEncoding(string encoded)
	{
		Assert.Throws<FormatException>(() => CxfEncoding.DecodeHex(encoded));
	}
}
