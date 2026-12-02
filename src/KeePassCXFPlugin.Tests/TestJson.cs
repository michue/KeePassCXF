// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using Xunit;

namespace KeePassCXFPlugin.Tests;

internal static class TestJson
{
	private static readonly JavaScriptSerializer Serializer = new JavaScriptSerializer();

	internal static string FixturePath(string relativePath) =>
		Path.Combine(new[] { AppContext.BaseDirectory, "TestData" }.Concat(
			relativePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries)).ToArray());

	internal static void AssertMatchesFixture(string relativePath, string actualJson,
		params (string Placeholder, string Value)[] replacements)
	{
		string expectedJson = File.ReadAllText(FixturePath(relativePath));
		foreach (var replacement in replacements)
			expectedJson = expectedJson.Replace(replacement.Placeholder, replacement.Value);

		var expected = (Dictionary<string, object>)Serializer.DeserializeObject(expectedJson);
		var actual = (Dictionary<string, object>)Serializer.DeserializeObject(actualJson);
		Assert.True(actual.TryGetValue("timestamp", out object timestamp));
		expected["timestamp"] = timestamp;
		Assert.Equal(Serializer.Serialize(SortKeys(expected)), Serializer.Serialize(SortKeys(actual)));
	}

	private static object SortKeys(object value)
	{
		if (value is IDictionary<string, object> dictionary)
			return new SortedDictionary<string, object>(dictionary.ToDictionary(
				pair => pair.Key, pair => SortKeys(pair.Value)), StringComparer.Ordinal);
		if (value is object[] array)
			return array.Select(SortKeys).ToArray();
		return value;
	}
}
