// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;
using System.Xml;
using KeePass.DataExchange;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Security;
using KeePassLib.Utility;
using SimpleBase;
using static KeePassCXF.KeePassEntryFields;

namespace KeePassCXF;

internal static class CxfExportWriter
{
	private const string ExporterRpId = "keepass.info";
	private const string ExporterDisplayName = "KeePassCXF";

	internal static bool Export(PwExportInfo exportInfo, Stream output, IStatusLogger statusLogger)
	{
		var database = exportInfo.ContextDatabase;
		string databaseFileName = database == null ? null : Path.GetFileName(database.IOConnectionInfo.Path);
		if (database == null || string.IsNullOrEmpty(databaseFileName))
		{
			statusLogger.SetText("The KeePass database context or file name is unavailable.", LogStatusType.Error);
			return false;
		}

		statusLogger.SetText("Collecting items for CXF export...", LogStatusType.Info);
		var items = new List<CxfItem>();
		if (!CollectGroupItems(exportInfo.DataGroup, database, items, statusLogger, out var error))
		{
			if (error != null) statusLogger.SetText(error, LogStatusType.Error);
			return false;
		}
		if (!TryCreateCollections(exportInfo.DataGroup, database, statusLogger, out var collections, out error))
		{
			if (error != null) statusLogger.SetText(error, LogStatusType.Error);
			return false;
		}

		var account = new CxfAccount
		{
			Id = ToBase64Url(database.RootGroup.Uuid.UuidBytes),
			Username = databaseFileName,
			Email = string.Empty,
			Collections = collections,
			Items = items.ToArray(),
		};
		var payload = new CxfHeader
		{
			Version = new CxfVersion { Major = 1, Minor = 0 },
			ExporterRpId = ExporterRpId,
			ExporterDisplayName = ExporterDisplayName,
			Timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
			Accounts = new[] { account },
		};

		statusLogger.SetText($"Writing {items.Count} item(s) in CXF format...", LogStatusType.Info);
		var serializer = new DataContractJsonSerializer(typeof(CxfHeader), new DataContractJsonSerializerSettings
		{
			EmitTypeInformation = EmitTypeInformation.Never,
			KnownTypes = new[] { typeof(CxfBasicAuth), typeof(CxfPasskey), typeof(CxfTotp), typeof(CxfCustomFields) },
		});
		using (var json = new MemoryStream())
		{
			using (XmlDictionaryWriter writer = JsonReaderWriterFactory.CreateJsonWriter(json, Encoding.UTF8, false, true))
			{
				serializer.WriteObject(writer, payload);
				writer.Flush();
			}
			var buffer = json.GetBuffer();
			try
			{
				output.Write(buffer, 0, checked((int)json.Length));
			}
			finally
			{
				Array.Clear(buffer, 0, buffer.Length);
			}
		}

		statusLogger.SetText($"Exported {items.Count} item(s).", LogStatusType.Info);
		return true;
	}

	private static bool CollectGroupItems(PwGroup group, PwDatabase database, List<CxfItem> items,
		IStatusLogger statusLogger, out string error)
	{
		error = null;
		if (IsExcludedGroup(group, database)) return true;
		for (uint i = 0; i < group.Entries.UCount; i++)
		{
			if (!statusLogger.ContinueWork()) return false;
			var entry = group.Entries.GetAt(i);
			if (!HasExportableCredentials(entry)) continue;
			if (!TryCreateItem(entry, out var item, out error)) return false;
			items.Add(item);
		}
		for (uint i = 0; i < group.Groups.UCount; i++)
			if (!CollectGroupItems(group.Groups.GetAt(i), database, items, statusLogger, out error)) return false;
		return true;
	}

	private static bool TryCreateCollections(PwGroup parentGroup, PwDatabase database, IStatusLogger statusLogger,
		out CxfCollection[] collections, out string error)
	{
		error = null;
		var result = new List<CxfCollection>();
		for (uint i = 0; i < parentGroup.Groups.UCount; i++)
		{
			var group = parentGroup.Groups.GetAt(i);
			if (IsExcludedGroup(group, database)) continue;
			if (!statusLogger.ContinueWork())
			{
				collections = Array.Empty<CxfCollection>();
				return false;
			}
			var linkedItems = new List<CxfLinkedItem>();
			for (uint entryIndex = 0; entryIndex < group.Entries.UCount; entryIndex++)
			{
				var entry = group.Entries.GetAt(entryIndex);
				if (HasExportableCredentials(entry)) linkedItems.Add(new CxfLinkedItem { Item = ToBase64Url(entry.Uuid.UuidBytes) });
			}

			if (!TryCreateCollections(group, database, statusLogger, out var subCollections, out error))
			{
				collections = Array.Empty<CxfCollection>();
				return false;
			}
			result.Add(new CxfCollection
			{
				Id = ToBase64Url(group.Uuid.UuidBytes),
				CreationAt = ToOptionalUnixTimeSeconds(group.CreationTime),
				ModifiedAt = ToOptionalUnixTimeSeconds(group.LastModificationTime),
				Title = group.Name,
				Subtitle = string.IsNullOrWhiteSpace(group.Notes) ? null : group.Notes,
				Items = linkedItems.ToArray(),
				SubCollections = subCollections.Length == 0 ? null : subCollections,
			});
		}
		collections = result.ToArray();
		return true;
	}

	private static bool IsExcludedGroup(PwGroup group, PwDatabase database)
	{
		var recycleBinUuid = database.RecycleBinUuid;
		var entryTemplatesGroupUuid = database.EntryTemplatesGroup;
		if ((!recycleBinUuid.IsZero && group.Uuid.Equals(recycleBinUuid))
			|| (!entryTemplatesGroupUuid.IsZero && group.Uuid.Equals(entryTemplatesGroupUuid)))
			return true;
		return false;
	}

	private static bool HasPasskey(PwEntry entry) =>
		entry.Strings.Exists(FieldPasskeyCredentialId)
		&& !string.IsNullOrEmpty(entry.Strings.ReadSafe(FieldPasskeyCredentialId));

	private static bool HasBasicAuth(PwEntry entry) =>
		!string.IsNullOrEmpty(entry.Strings.ReadSafe(PwDefs.UserNameField))
		|| !string.IsNullOrEmpty(entry.Strings.ReadSafe(PwDefs.PasswordField));

	private static bool HasTotpConfiguration(PwEntry entry) =>
		entry.Strings.Exists(FieldTotpSecret)
		|| entry.Strings.Exists(FieldTotpSecretHex)
		|| entry.Strings.Exists(FieldTotpSecretBase32)
		|| entry.Strings.Exists(FieldTotpSecretBase64)
		|| entry.Strings.Exists(FieldTotpLength)
		|| entry.Strings.Exists(FieldTotpPeriod)
		|| entry.Strings.Exists(FieldTotpAlgorithm);

	private static bool HasExportableCredentials(PwEntry entry) =>
		HasPasskey(entry) || HasBasicAuth(entry) || HasTotpConfiguration(entry) || GetCustomFields(entry).Length > 0;

	private static bool TryCreateItem(PwEntry entry, out CxfItem item, out string error)
	{
		item = null;
		error = null;
		var credentials = new List<CxfCredential>();
		byte[] der = null;
		try
		{
			if (HasPasskey(entry))
			{
				var credentialId = entry.Strings.ReadSafe(FieldPasskeyCredentialId);
				var relyingParty = entry.Strings.ReadSafe(FieldPasskeyRelyingParty);
				var privateKey = entry.Strings.GetSafe(FieldPasskeyPrivateKey);
				if (string.IsNullOrEmpty(relyingParty))
				{
					error = $"Passkey entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has no relying party ID and was not exported.";
					return false;
				}
				if (privateKey == null || privateKey.IsEmpty)
				{
					error = $"Passkey entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has no private key and was not exported.";
					return false;
				}

				der = DecodePkcs8PrivateKey(privateKey);
				if (der.Length == 0)
					throw new InvalidDataException("The PKCS#8 private key is empty.");
				credentials.Add(new CxfPasskey
				{
					Type = "passkey",
					CredentialId = credentialId,
					RpId = relyingParty,
					Username = entry.Strings.ReadSafe(FieldPasskeyUsername),
					UserDisplayName = string.Empty,
					UserHandle = entry.Strings.ReadSafe(FieldPasskeyUserHandle),
					Key = ToBase64Url(der),
				});
			}
			if (HasTotpConfiguration(entry))
			{
				if (!TryCreateTotp(entry, out var totp, out error)) return false;
				credentials.Add(totp);
			}
			var customFields = GetCustomFields(entry);
			if (customFields.Length > 0)
				credentials.Add(new CxfCustomFields { Type = "custom-fields", Fields = customFields });
			if (HasBasicAuth(entry))
			{
				string username = entry.Strings.ReadSafe(PwDefs.UserNameField);
				string password = entry.Strings.ReadSafe(PwDefs.PasswordField);
				credentials.Insert(0, new CxfBasicAuth
				{
					Type = "basic-auth",
					Username = string.IsNullOrEmpty(username) ? null : new CxfEditableField
					{
						FieldType = "string",
						Value = username,
						Label = KeePass.Resources.KPRes.UserName,
					},
					Password = string.IsNullOrEmpty(password) ? null : new CxfEditableField
					{
						FieldType = "concealed-string",
						Value = password,
						Label = KeePass.Resources.KPRes.Password,
					},
				});
			}
			string url = entry.Strings.ReadSafe(PwDefs.UrlField);
			var androidApps = GetAndroidApps(entry);
			CxfCredentialScope scope = string.IsNullOrEmpty(url) && androidApps.Length == 0 ? null : new CxfCredentialScope
			{
				Urls = string.IsNullOrEmpty(url) ? Array.Empty<string>() : new[] { url },
				AndroidApps = androidApps,
			};
			item = new CxfItem
			{
				Id = ToBase64Url(entry.Uuid.UuidBytes),
				CreationAt = ToUnixTimeSeconds(entry.CreationTime),
				ModifiedAt = ToUnixTimeSeconds(entry.LastModificationTime),
				Title = entry.Strings.ReadSafe(PwDefs.TitleField),
				Subtitle = string.IsNullOrEmpty(entry.Strings.ReadSafe(PwDefs.NotesField))
					? null
					: entry.Strings.ReadSafe(PwDefs.NotesField),
				Scope = scope,
				Credentials = credentials.ToArray(),
				Tags = entry.Tags.Count == 0 ? null : entry.Tags.ToArray(),
			};
			return true;
		}
		catch (FormatException)
		{
			error = $"Passkey entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has an invalid PKCS#8 private key and was not exported.";
			return false;
		}
		catch (InvalidDataException)
		{
			error = $"Passkey entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has an invalid PKCS#8 private key and was not exported.";
			return false;
		}
		finally
		{
			if (der != null) MemUtil.ZeroByteArray(der);
		}
	}

	private static CxfEditableField[] GetCustomFields(PwEntry entry)
	{
		var fields = new List<CxfEditableField>();
		foreach (var pair in entry.Strings)
		{
			if (string.IsNullOrEmpty(pair.Key) || IsMappedEntryField(pair.Key)) continue;
			fields.Add(new CxfEditableField
			{
				FieldType = pair.Value.IsProtected ? "concealed-string" : "string",
				Value = pair.Value.ReadString(),
				Label = pair.Key,
			});
		}
		return fields.ToArray();
	}

	private static bool IsMappedEntryField(string name)
	{
		if (string.Equals(name, PwDefs.TitleField, StringComparison.Ordinal)
			|| string.Equals(name, PwDefs.UserNameField, StringComparison.Ordinal)
			|| string.Equals(name, PwDefs.PasswordField, StringComparison.Ordinal)
			|| string.Equals(name, PwDefs.UrlField, StringComparison.Ordinal)
			|| string.Equals(name, PwDefs.NotesField, StringComparison.Ordinal)
			|| string.Equals(name, FieldPasskeyCredentialId, StringComparison.Ordinal)
			|| string.Equals(name, FieldPasskeyPrivateKey, StringComparison.Ordinal)
			|| string.Equals(name, FieldPasskeyRelyingParty, StringComparison.Ordinal)
			|| string.Equals(name, FieldPasskeyUserHandle, StringComparison.Ordinal)
			|| string.Equals(name, FieldPasskeyUsername, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpSecret, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpSecretHex, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpSecretBase32, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpSecretBase64, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpLength, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpPeriod, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpAlgorithm, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpUsername, StringComparison.Ordinal)
			|| string.Equals(name, FieldTotpIssuer, StringComparison.Ordinal))
			return true;

		return IsNumberedEntryField(name, FieldAndroidApp)
			|| IsNumberedEntryField(name, FieldAndroidAppCertificate)
			|| IsNumberedEntryField(name, FieldAndroidAppName);
	}

	private static bool IsNumberedEntryField(string name, string prefix)
	{
		if (!name.StartsWith(prefix, StringComparison.Ordinal) || name.Length == prefix.Length) return false;
		for (int i = prefix.Length; i < name.Length; i++)
			if (name[i] < '0' || name[i] > '9') return false;
		return true;
	}

	private static CxfAndroidAppId[] GetAndroidApps(PwEntry entry)
	{
		var androidApps = new List<CxfAndroidAppId>();
		for (uint index = 1; ; index++)
		{
			string suffix = index.ToString(CultureInfo.InvariantCulture);
			string bundleIdField = FieldAndroidApp + suffix;
			if (!entry.Strings.Exists(bundleIdField)) break;
			string bundleId = entry.Strings.ReadSafe(bundleIdField);
			if (string.IsNullOrWhiteSpace(bundleId)) continue;

			androidApps.Add(new CxfAndroidAppId { BundleId = bundleId });
		}
		return androidApps.ToArray();
	}

	private static bool TryCreateTotp(PwEntry entry, out CxfTotp totp, out string error)
	{
		totp = null;
		error = null;
		var secretFields = new[] { FieldTotpSecret, FieldTotpSecretHex, FieldTotpSecretBase32, FieldTotpSecretBase64 };
		int secretFieldCount = 0;
		string secretField = null;
		foreach (string field in secretFields)
		{
			if (!entry.Strings.Exists(field)) continue;
			secretField = field;
			secretFieldCount++;
		}
		if (secretFieldCount != 1)
		{
			error = $"Entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' must have exactly one KeePass TOTP secret field.";
			return false;
		}

		string secretValue = entry.Strings.ReadSafe(secretField);
		if (string.IsNullOrEmpty(secretValue))
		{
			error = $"Entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has an empty KeePass TOTP secret.";
			return false;
		}

		byte[] secret = null;
		try
		{
			switch (secretField)
			{
				case FieldTotpSecret:
					secret = Encoding.UTF8.GetBytes(secretValue);
					break;
				case FieldTotpSecretHex:
					secret = DecodeHex(secretValue);
					break;
				case FieldTotpSecretBase32:
					secret = DecodeBase32(secretValue);
					break;
				case FieldTotpSecretBase64:
					secret = Convert.FromBase64String(secretValue);
					break;
			}
			if (secret.Length == 0)
				throw new FormatException("The decoded TOTP secret is empty.");

			if (!TryReadTotpNumber(entry, FieldTotpPeriod, 30, ushort.MaxValue, out ushort period)
				|| period == 0)
				throw new FormatException("The TOTP period must be an integer between 1 and 65535.");
			if (!TryReadTotpNumber(entry, FieldTotpLength, 6, 8, out ushort digits)
				|| digits == 0)
				throw new FormatException("The TOTP length must be an integer between 1 and 8.");

			string algorithm = entry.Strings.ReadSafe(FieldTotpAlgorithm);
			string cxfAlgorithm;
			if (string.IsNullOrEmpty(algorithm) || IsTotpAlgorithm(algorithm, "sha1", "hmac-sha-1"))
				cxfAlgorithm = "sha1";
			else if (IsTotpAlgorithm(algorithm, "sha256", "hmac-sha-256"))
				cxfAlgorithm = "sha256";
			else if (IsTotpAlgorithm(algorithm, "sha512", "hmac-sha-512"))
				cxfAlgorithm = "sha512";
			else
				throw new FormatException("The TOTP algorithm is not supported.");

			totp = new CxfTotp
			{
				Type = "totp",
				Secret = EncodeBase32(secret),
				Period = period,
				Digits = digits,
				Algorithm = cxfAlgorithm,
			};
			return true;
		}
		catch (FormatException ex)
		{
			error = $"Entry '{entry.Strings.ReadSafe(PwDefs.TitleField)}' has invalid KeePass TOTP configuration: {ex.Message}";
			return false;
		}
		finally
		{
			if (secret != null) MemUtil.ZeroByteArray(secret);
		}
	}

	private static bool TryReadTotpNumber(PwEntry entry, string field, ushort defaultValue, ushort maximum,
		out ushort value)
	{
		string text = entry.Strings.ReadSafe(field);
		if (string.IsNullOrEmpty(text))
		{
			value = defaultValue;
			return true;
		}
		return ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value)
			&& value <= maximum;
	}

	private static bool IsTotpAlgorithm(string value, string shortName, string keepassName) =>
		string.Equals(value, shortName, StringComparison.OrdinalIgnoreCase)
		|| string.Equals(value, keepassName, StringComparison.OrdinalIgnoreCase);

	private static byte[] DecodeHex(string value)
	{
		if (string.IsNullOrEmpty(value) || value.Length % 2 != 0)
			throw new FormatException("The hexadecimal TOTP secret must contain pairs of digits.");
		return Base16.Decode(value).ToArray();
	}

	private static byte[] DecodeBase32(string value)
	{
		if (string.IsNullOrEmpty(value))
			throw new FormatException("The base32 TOTP secret is empty.");
		return Base32.Rfc4648.Decode(value).ToArray();
	}

	private static string EncodeBase32(byte[] value) => Base32.Rfc4648.Encode(value, padding: false);

	private static long? ToOptionalUnixTimeSeconds(DateTime value)
	{
		long timestamp = ToUnixTimeSeconds(value);
		return timestamp < 0 ? (long?)null : timestamp;
	}

	private static long ToUnixTimeSeconds(DateTime value)
	{
		var utc = value.Kind == DateTimeKind.Local
			? value.ToUniversalTime()
			: DateTime.SpecifyKind(value, DateTimeKind.Utc);
		return new DateTimeOffset(utc).ToUnixTimeSeconds();
	}

	private static byte[] DecodePkcs8PrivateKey(ProtectedString protectedKey)
	{
		byte[] pem = protectedKey.ReadUtf8();
		char[] base64 = null;
		try
		{
			byte[] begin = Encoding.ASCII.GetBytes("-----BEGIN PRIVATE KEY-----");
			byte[] end = Encoding.ASCII.GetBytes("-----END PRIVATE KEY-----");
			int bodyStart = IndexOf(pem, begin);
			if (bodyStart < 0)
				throw new InvalidDataException("Expected an unencrypted PKCS#8 PEM private key.");
			bodyStart += begin.Length;
			int bodyEnd = IndexOf(pem, end, bodyStart);
			if (bodyEnd < 0)
				throw new InvalidDataException("The PKCS#8 PEM footer is missing.");

			base64 = new char[bodyEnd - bodyStart];
			int count = 0;
			for (int i = bodyStart; i < bodyEnd; i++)
			{
				byte b = pem[i];
				if (b == '\r' || b == '\n' || b == ' ' || b == '\t') continue;
				if (b > 0x7f) throw new InvalidDataException("The PKCS#8 PEM body is not ASCII.");
				base64[count++] = (char)b;
			}
			return Convert.FromBase64CharArray(base64, 0, count);
		}
		finally
		{
			MemUtil.ZeroByteArray(pem);
			if (base64 != null) Array.Clear(base64, 0, base64.Length);
		}
	}

	private static int IndexOf(byte[] data, byte[] value, int start = 0)
	{
		for (int i = start; i <= data.Length - value.Length; i++)
		{
			int j = 0;
			while (j < value.Length && data[i + j] == value[j]) j++;
			if (j == value.Length) return i;
		}
		return -1;
	}

	private static string ToBase64Url(byte[] value) =>
		Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
