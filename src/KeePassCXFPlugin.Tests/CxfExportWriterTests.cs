// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using KeePass.DataExchange;
using KeePassCXF;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Keys;
using KeePassLib.Security;
using KeePassLib.Serialization;
using Xunit;
using static KeePassCXF.KeePassEntryFields;

namespace KeePassCXFPlugin.Tests;

public class CxfExportWriterTests
{
	[Fact]
	public void Export_WritesPasskeyAsCxfJsonAndUsesPkcs8DerBase64Url()
	{
		byte[] der = { 0x30, 0x03, 0x02, 0x01, 0x01 };
		var database = NewDatabase();
		var entry = NewPasskeyEntry(der);
		entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "Passkey notes"));
		entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false, "https://example.com/login"));
		entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "standard-password"));
		entry.AddTag("work");
		entry.AddTag("security");
		var secondEntry = NewPasskeyEntry(der);
		secondEntry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Second passkey"));
		secondEntry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, string.Empty));
		DateTime creationTime = DateTimeOffset.FromUnixTimeSeconds(1705142400).UtcDateTime;
		DateTime modificationTime = DateTimeOffset.FromUnixTimeSeconds(1705228800).UtcDateTime;
		entry.CreationTime = creationTime;
		entry.LastModificationTime = modificationTime;
		secondEntry.CreationTime = creationTime;
		secondEntry.LastModificationTime = modificationTime;
		database.RootGroup.AddEntry(entry, true);
		database.RootGroup.AddEntry(secondEntry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		var json = Encoding.UTF8.GetString(output.ToArray());
		TestJson.AssertMatchesFixture("Export\\passkey-basic-auth.json", json,
			("__ACCOUNT_ID__", EncodeBase64Url(database.RootGroup.Uuid.UuidBytes)),
			("__ITEM_ID__", EncodeBase64Url(entry.Uuid.UuidBytes)),
			("__SECOND_ITEM_ID__", EncodeBase64Url(secondEntry.Uuid.UuidBytes)),
			("__USERNAME_LABEL__", KeePass.Resources.KPRes.UserName),
			("__PASSWORD_LABEL__", KeePass.Resources.KPRes.Password));
	}

	[Fact]
	public void Export_MapsNestedKeePassGroupsToCollectionsAndLinkedItems()
	{
		var database = NewDatabase();
		var folder = new PwGroup(true, true) { Name = "Folder", Notes = "Folder notes" };
		var nestedFolder = new PwGroup(true, true) { Name = "Nested folder" };
		var folderEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		var nestedEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		database.RootGroup.AddGroup(folder, true);
		Assert.Equal("Folder notes", folder.Notes);
		folder.AddEntry(folderEntry, true);
		folder.AddGroup(nestedFolder, true);
		nestedFolder.AddEntry(nestedEntry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string json = Encoding.UTF8.GetString(output.ToArray());
		string compactJson = Regex.Replace(json, @"\s+", string.Empty);
		string folderId = EncodeBase64Url(folder.Uuid.UuidBytes);
		string nestedFolderId = EncodeBase64Url(nestedFolder.Uuid.UuidBytes);
		string folderEntryId = EncodeBase64Url(folderEntry.Uuid.UuidBytes);
		string nestedEntryId = EncodeBase64Url(nestedEntry.Uuid.UuidBytes);
		Assert.Contains("\"id\":\"" + folderId + "\"", compactJson);
		Assert.Contains("\"title\":\"Folder\"", compactJson);
		Assert.Contains("\"subtitle\": \"Folder notes\"", json);
		Assert.Contains("\"items\":[{\"item\":\"" + folderEntryId + "\"}]", compactJson);
		Assert.Contains("\"id\":\"" + nestedFolderId + "\"", compactJson);
		Assert.Contains("\"title\": \"Nested folder\"", json);
		Assert.Contains("\"items\":[{\"item\":\"" + nestedEntryId + "\"}]", compactJson);
		Assert.Single(Regex.Matches(compactJson, "\\\"subtitle\\\":"));
		Assert.Single(Regex.Matches(compactJson, "\\\"subCollections\\\":"));
	}

	[Fact]
	public void Export_SkipsEntriesAndCollectionsUnderRecycleBinAndEntryTemplatesGroups()
	{
		var database = NewDatabase();
		var recycleBin = new PwGroup(true, true) { Name = "Recycle Bin" };
		var recycleBinChild = new PwGroup(true, true) { Name = "Recycle Bin child" };
		var templates = new PwGroup(true, true) { Name = "Entry templates" };
		var templatesChild = new PwGroup(true, true) { Name = "Templates child" };
		var includedGroup = new PwGroup(true, true) { Name = "Included" };
		var recycleBinEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		var recycleBinChildEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		var templatesEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		var templatesChildEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		var includedEntry = NewPasskeyEntry(new byte[] { 0x30, 0x03, 0x02, 0x01, 0x01 });
		database.RootGroup.AddGroup(recycleBin, true);
		database.RootGroup.AddGroup(templates, true);
		database.RootGroup.AddGroup(includedGroup, true);
		recycleBin.AddEntry(recycleBinEntry, true);
		recycleBin.AddGroup(recycleBinChild, true);
		recycleBinChild.AddEntry(recycleBinChildEntry, true);
		templates.AddEntry(templatesEntry, true);
		templates.AddGroup(templatesChild, true);
		templatesChild.AddEntry(templatesChildEntry, true);
		includedGroup.AddEntry(includedEntry, true);
		database.RecycleBinUuid = recycleBin.Uuid;
		database.EntryTemplatesGroup = templates.Uuid;
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string json = Encoding.UTF8.GetString(output.ToArray());
		string compactJson = Regex.Replace(json, @"\s+", string.Empty);
		Assert.Contains("\"id\":\"" + EncodeBase64Url(includedEntry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.DoesNotContain("\"id\":\"" + EncodeBase64Url(recycleBinEntry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.DoesNotContain("\"id\":\"" + EncodeBase64Url(recycleBinChildEntry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.DoesNotContain("\"id\":\"" + EncodeBase64Url(templatesEntry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.DoesNotContain("\"id\":\"" + EncodeBase64Url(templatesChildEntry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.Contains("\"title\":\"Included\"", compactJson);
		Assert.DoesNotContain("\"title\":\"Recycle Bin\"", compactJson);
		Assert.DoesNotContain("\"title\":\"Recycle Bin child\"", compactJson);
		Assert.DoesNotContain("\"title\":\"Entry templates\"", compactJson);
		Assert.DoesNotContain("\"title\":\"Templates child\"", compactJson);
	}

	[Fact]
	public void Export_ExportsNotesOnlyEntryAsNoteCredentialWithoutSubtitle()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Notes only"));
		entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, "Keep this note"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		var document = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(output.ToArray()));
		var accounts = (IList)document["accounts"];
		var account = (Dictionary<string, object>)accounts[0];
		var items = (IList)account["items"];
		var item = Assert.IsType<Dictionary<string, object>>(items[0]);
		Assert.False(item.ContainsKey("subtitle"));
		var credentials = (IList)item["credentials"];
		var note = Assert.IsType<Dictionary<string, object>>(credentials[0]);
		Assert.Equal("note", note["type"]);
		var content = Assert.IsType<Dictionary<string, object>>(note["content"]);
		Assert.Equal("string", content["fieldType"]);
		Assert.Equal("Keep this note", content["value"]);
	}

	[Fact]
	public void Export_MapsRemainingStringFieldsToCustomFieldsAndKeepsProtectionSemantics()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Custom-only entry"));
		entry.Strings.Set("department", new ProtectedString(false, "Research"));
		entry.Strings.Set("recovery-code", new ProtectedString(true, "secret-value"));
		entry.Strings.Set(FieldPasskeyUsername, new ProtectedString(false, "passkey-user"));
		entry.Strings.Set(FieldTotpIssuer, new ProtectedString(false, "issuer"));
		entry.Strings.Set(FieldAndroidApp + "1", new ProtectedString(false, "com.example.app"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		var document = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(output.ToArray()));
		var accounts = (IList)document["accounts"];
		var account = (Dictionary<string, object>)accounts[0];
		var items = (IList)account["items"];
		var item = (Dictionary<string, object>)items[0];
		var credentials = (IList)item["credentials"];
		var customFields = Assert.IsType<Dictionary<string, object>>(credentials[0]);
		Assert.Equal("custom-fields", customFields["type"]);
		var fields = (IList)customFields["fields"];
		Assert.Equal(2, fields.Count);
		var fieldsByLabel = fields.Cast<Dictionary<string, object>>()
			.ToDictionary(field => (string)field["label"]);
		var department = fieldsByLabel["department"];
		Assert.Equal("string", department["fieldType"]);
		Assert.Equal("Research", department["value"]);
		var recoveryCode = fieldsByLabel["recovery-code"];
		Assert.Equal("concealed-string", recoveryCode["fieldType"]);
		Assert.Equal("secret-value", recoveryCode["value"]);
	}

	[Fact]
	public void Export_MapsNumberedAndroidAppFieldsToCredentialScope()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Android app login"));
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "app-user"));
		entry.Strings.Set(FieldAndroidApp + "1", new ProtectedString(false, "com.example.first"));
		entry.Strings.Set(FieldAndroidAppCertificate + "1", new ProtectedString(false, "sha256/first-fingerprint"));
		entry.Strings.Set(FieldAndroidAppName + "1", new ProtectedString(false, "First app"));
		entry.Strings.Set(FieldAndroidApp + "2", new ProtectedString(false, "com.example.second"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		var document = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(output.ToArray()));
		var accounts = (IList)document["accounts"];
		var account = (Dictionary<string, object>)accounts[0];
		var items = (IList)account["items"];
		var item = (Dictionary<string, object>)items[0];
		var scope = (Dictionary<string, object>)item["scope"];
		Assert.Empty((IList)scope["urls"]);
		var androidApps = (IList)scope["androidApps"];
		Assert.Equal(2, androidApps.Count);
		var first = (Dictionary<string, object>)androidApps[0];
		Assert.Equal("com.example.first", first["bundleId"]);
		Assert.False(first.ContainsKey("certificate"));
		Assert.False(first.ContainsKey("name"));
		var second = (Dictionary<string, object>)androidApps[1];
		Assert.Equal("com.example.second", second["bundleId"]);
		Assert.False(second.ContainsKey("certificate"));
		Assert.False(second.ContainsKey("name"));
	}

	[Theory]
	[InlineData(FieldTotpSecret, "foo")]
	[InlineData(FieldTotpSecretHex, "666f6f")]
	[InlineData(FieldTotpSecretBase32, "MZXW6")]
	[InlineData(FieldTotpSecretBase64, "Zm9v")]
	public void Export_MapsKeePassTotpSecretEncodingsToBase32(string secretField, string secret)
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "ExampleIssuer"));
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "totp-user"));
		entry.Strings.Set(secretField, new ProtectedString(true, secret));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string compactJson = Regex.Replace(Encoding.UTF8.GetString(output.ToArray()), @"\s+", string.Empty);
		Assert.Contains("{\"type\":\"totp\",\"secret\":\"MZXW6\",\"period\":30,\"digits\":6,\"algorithm\":\"sha1\"}", compactJson);
	}

	[Fact]
	public void Export_DoesNotInferTotpUsernameOrIssuerFromEntryFields()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Item title"));
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "entry-user"));
		entry.Strings.Set(FieldTotpSecretBase32, new ProtectedString(true, "MZXW6"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string compactJson = Regex.Replace(Encoding.UTF8.GetString(output.ToArray()), @"\s+", string.Empty);
		Assert.Contains("{\"type\":\"totp\",\"secret\":\"MZXW6\",\"period\":30,\"digits\":6,\"algorithm\":\"sha1\"}", compactJson);
		Assert.DoesNotContain("\"issuer\":", compactJson);
	}

	[Fact]
	public void Export_MapsTotpParametersAndHmacAlgorithm()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Example"));
		entry.Strings.Set(FieldTotpSecretBase32, new ProtectedString(true, "JBSWY3DPEHPK3PXP"));
		entry.Strings.Set(FieldTotpLength, new ProtectedString(false, "8"));
		entry.Strings.Set(FieldTotpPeriod, new ProtectedString(false, "45"));
		entry.Strings.Set(FieldTotpAlgorithm, new ProtectedString(false, "HMAC-SHA-512"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string compactJson = Regex.Replace(Encoding.UTF8.GetString(output.ToArray()), @"\s+", string.Empty);
		Assert.Contains("{\"type\":\"totp\",\"secret\":\"JBSWY3DPEHPK3PXP\",\"period\":45,\"digits\":8,\"algorithm\":\"sha512\"}", compactJson);
	}

	[Fact]
	public void Export_RejectsMultipleTotpSecretFieldsWithoutWritingPayload()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(FieldTotpSecretBase32, new ProtectedString(true, "MZXW6"));
		entry.Strings.Set(FieldTotpSecretHex, new ProtectedString(true, "666f6f"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.False(exported);
		Assert.Equal(0, output.Length);
	}

	[Theory]
	[InlineData(FieldTotpLength, "9")]
	[InlineData(FieldTotpPeriod, "0")]
	[InlineData(FieldTotpAlgorithm, "HMAC-SHA-384")]
	public void Export_RejectsInvalidTotpParametersWithoutWritingPayload(string field, string value)
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(FieldTotpSecretBase32, new ProtectedString(true, "MZXW6"));
		entry.Strings.Set(field, new ProtectedString(false, value));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.False(exported);
		Assert.Equal(0, output.Length);
	}

	[Fact]
	public void Export_BasicAuthOnlyEntryDoesNotRequirePasskeyData()
	{
		var database = NewDatabase();
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Basic login"));
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "basic-user"));
		entry.Strings.Set(PwDefs.PasswordField, new ProtectedString(true, "basic-password"));
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		string compactJson = Regex.Replace(Encoding.UTF8.GetString(output.ToArray()), @"\s+", string.Empty);
		Assert.Contains("\"id\":\"" + EncodeBase64Url(entry.Uuid.UuidBytes) + "\"", compactJson);
		Assert.Contains("\"type\":\"basic-auth\",\"username\":{\"fieldType\":\"string\",\"value\":\"basic-user\"", compactJson);
		Assert.Contains("\"password\":{\"fieldType\":\"concealed-string\",\"value\":\"basic-password\"", compactJson);
		string json = Encoding.UTF8.GetString(output.ToArray());
		Assert.Contains("\"label\": \"" + KeePass.Resources.KPRes.UserName + "\"", json);
		Assert.Contains("\"label\": \"" + KeePass.Resources.KPRes.Password + "\"", json);
		Assert.DoesNotContain("\"type\":\"passkey\"", compactJson);
	}

	[Fact]
	public void Export_SkipsEntriesWithoutPasskeysOrBasicAuth()
	{
		var database = NewDatabase();
		database.RootGroup.AddEntry(new PwEntry(true, true), true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.True(exported);
		var json = Encoding.UTF8.GetString(output.ToArray());
		Assert.Contains("\"accounts\":[{", Regex.Replace(json, @"\s+", string.Empty));
		Assert.Contains("\"items\":[]", Regex.Replace(json, @"\s+", string.Empty));
	}

	[Fact]
	public void Export_WithMalformedPrivateKeyReturnsFalseWithoutWritingPayload()
	{
		var entry = NewPasskeyEntry(new byte[] { 0x30 });
		entry.Strings.Set(FieldPasskeyPrivateKey, new ProtectedString(true, "not a PEM key"));
		var database = NewDatabase();
		database.RootGroup.AddEntry(entry, true);
		using var output = new MemoryStream();

		bool exported = CxfExportWriter.Export(new PwExportInfo(database.RootGroup, database), output, new TestStatusLogger());

		Assert.False(exported);
		Assert.Equal(0, output.Length);
	}

	private static PwDatabase NewDatabase()
	{
		var database = new PwDatabase();
		database.New(IOConnectionInfo.FromPath("cxf-import-test.kdbx"), new CompositeKey());
		return database;
	}

	private static string EncodeBase64Url(byte[] value) =>
		Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

	private static PwEntry NewPasskeyEntry(byte[] der)
	{
		string encodedKey = Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks);
		var entry = new PwEntry(true, true);
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, "Example passkey"));
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, "account-user"));
		entry.Strings.Set(FieldPasskeyCredentialId, new ProtectedString(true, "Y3JlZGVudGlhbElk"));
		entry.Strings.Set(FieldPasskeyPrivateKey, new ProtectedString(true,
			"-----BEGIN PRIVATE KEY-----\r\n" + encodedKey + "\r\n-----END PRIVATE KEY-----\r\n"));
		entry.Strings.Set(FieldPasskeyRelyingParty, new ProtectedString(false, "example.com"));
		entry.Strings.Set(FieldPasskeyUserHandle, new ProtectedString(true, "dXNlci1oYW5kbGU"));
		entry.Strings.Set(FieldPasskeyUsername, new ProtectedString(false, "passkey-user"));
		return entry;
	}

	private sealed class TestStatusLogger : IStatusLogger
	{
		public void StartLogging(string strOperation, bool bWriteOperationToLog) { }
		public void EndLogging() { }
		public bool SetProgress(uint uPercent) => true;
		public bool SetText(string strText, LogStatusType lsType) => true;
		public bool ContinueWork() => true;
	}
}
