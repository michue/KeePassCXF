// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.Serialization;
using System.Text;
using System.Web.Script.Serialization;
using KeePassLib;
using KeePassLib.Interfaces;
using KeePassLib.Security;
using KeePassLib.Utility;
using static KeePassCXF.KeePassEntryFields;

namespace KeePassCXF;

internal static class CxfImportReader
{
	internal static void Import(PwDatabase database, Stream input, IStatusLogger statusLogger)
	{
		statusLogger.StartLogging("Importing from CXF ...", true);

		CxfHeader document;
		try
		{
			var serializer = new JavaScriptSerializer { MaxJsonLength = int.MaxValue, RecursionLimit = 100 };
			using (var reader = new StreamReader(input, Encoding.UTF8, true, 4096, true))
			{
				var root = AsObject(serializer.DeserializeObject(reader.ReadToEnd()), "CXF document");
				document = ParseDocument(root, statusLogger);
			}
			ValidateHeader(document);
		}
		catch (SerializationException ex)
		{
			ReportInvalidDocument(statusLogger, ex);
			return;
		}
		catch (InvalidOperationException ex)
		{
			ReportInvalidDocument(statusLogger, ex);
			return;
		}
		catch (ArgumentException ex)
		{
			ReportInvalidDocument(statusLogger, ex);
			return;
		}

		var importedEntries = new List<ImportedEntry>();
		int itemsRead = 0;
		foreach (var account in document.Accounts)
		{
			if (account?.Items == null) continue;

			for (int itemIndex = 0; itemIndex < account.Items.Length; itemIndex++)
			{
				var item = account.Items[itemIndex];
				if (item == null) continue;
				try
				{
					var entry = CreateItemEntry(item, true);
					var validCredentials = new List<CxfCredential>();
					var itemCredentials = item.Credentials ?? Array.Empty<CxfCredential>();
					for (int credentialIndex = 0; credentialIndex < itemCredentials.Length; credentialIndex++)
					{
						var credential = itemCredentials[credentialIndex];
						try
						{
							ValidateCredentialForImport(credential);
							validCredentials.Add(credential);
						}
						catch (Exception ex) when (ex is InvalidDataException || ex is FormatException
							|| ex is ArgumentException)
						{
							SkipMalformedCredential(statusLogger, item.Title ?? item.Id, credentialIndex + 1, ex);
						}
					}

					var passkeys = validCredentials.OfType<CxfPasskey>().ToArray();
					var basicAuths = validCredentials.OfType<CxfBasicAuth>().ToArray();
					var totps = validCredentials.OfType<CxfTotp>().ToArray();
					var notes = validCredentials.OfType<CxfNote>().ToArray();
					var customFields = validCredentials.OfType<CxfCustomFields>().ToArray();
					if (passkeys.Length > 1)
						statusLogger.SetText($"Item '{item.Title ?? item.Id}' contains multiple passkey credentials; each will be imported as a separate entry.", LogStatusType.Warning);
					if (basicAuths.Length > 1)
						statusLogger.SetText($"Item '{item.Title ?? item.Id}' contains multiple basic-auth credentials; all will be imported.", LogStatusType.Warning);
					if (totps.Length > 1)
						statusLogger.SetText($"Item '{item.Title ?? item.Id}' contains multiple TOTP credentials; each will be imported as a separate entry.", LogStatusType.Warning);
					if (item.Scope?.Urls != null && item.Scope.Urls.Length > 1)
						statusLogger.SetText($"Item '{item.Title ?? item.Id}' specifies multiple scope URLs; only the first URL will be imported.", LogStatusType.Warning);
					if (passkeys.Length == 0 && basicAuths.Length == 0 && totps.Length == 0 && notes.Length == 0
						&& !customFields.Any(fields => fields.Fields.Length > 0)) continue;

					int credentialsAdded = 0;
					if (basicAuths.Length > 0)
					{
						if (!statusLogger.ContinueWork()) return;
						AddBasicAuth(entry, basicAuths[0]);
						credentialsAdded++;
					}
					if (passkeys.Length > 0)
					{
						if (!statusLogger.ContinueWork()) return;
						AddPasskey(entry, passkeys[0]);
						credentialsAdded++;
					}
					if (totps.Length > 0)
					{
						if (!statusLogger.ContinueWork()) return;
						AddTotp(entry, totps[0]);
						credentialsAdded++;
					}
					if (notes.Length > 0)
					{
						if (!statusLogger.ContinueWork()) return;
						AddNotes(entry, notes);
						credentialsAdded++;
					}
					foreach (var fields in customFields)
					{
						if (fields.Fields.Length == 0) continue;
						if (!statusLogger.ContinueWork()) return;
						AddCustomFields(entry, fields);
						credentialsAdded++;
					}
					if (credentialsAdded > 0)
					{
						importedEntries.Add(new ImportedEntry
						{
							Account = account,
							ItemId = item.Id,
							Entry = entry,
							TargetGroup = database.RootGroup,
						});
						itemsRead++;
					}

					for (int i = 1; i < basicAuths.Length; i++)
					{
						if (!statusLogger.ContinueWork()) return;
						var additionalEntry = CreateItemEntry(item, false);
						AddBasicAuth(additionalEntry, basicAuths[i]);
						importedEntries.Add(new ImportedEntry
						{
							Account = account,
							ItemId = item.Id,
							Entry = additionalEntry,
							TargetGroup = database.RootGroup,
						});
					}

					for (int i = 1; i < passkeys.Length; i++)
					{
						if (!statusLogger.ContinueWork()) return;
						var additionalEntry = CreateItemEntry(item, false);
						AddPasskey(additionalEntry, passkeys[i]);
						importedEntries.Add(new ImportedEntry
						{
							Account = account,
							ItemId = item.Id,
							Entry = additionalEntry,
							TargetGroup = database.RootGroup,
						});
					}

					for (int i = 1; i < totps.Length; i++)
					{
						if (!statusLogger.ContinueWork()) return;
						var additionalEntry = CreateItemEntry(item, false);
						AddTotp(additionalEntry, totps[i]);
						importedEntries.Add(new ImportedEntry
						{
							Account = account,
							ItemId = item.Id,
							Entry = additionalEntry,
							TargetGroup = database.RootGroup,
						});
					}
				}
				catch (Exception ex) when (ex is InvalidDataException || ex is FormatException
					|| ex is ArgumentOutOfRangeException)
				{
					SkipMalformedItem(statusLogger, item.Title ?? item.Id ?? $"#{itemIndex + 1}", ex);
				}
			}
		}

		if (!database.IsOpen)
		{
			statusLogger.SetText("Cannot import CXF entries into a closed KeePass database.", LogStatusType.Error);
			return;
		}

		if (!statusLogger.ContinueWork()) return;

		string itemLabel = itemsRead == 1 ? "item" : "items";
		string accountLabel = document.Accounts.Length == 1 ? "account" : "accounts";
		statusLogger.SetText($"Importing {itemsRead} {itemLabel} from {document.Accounts.Length} {accountLabel}...", LogStatusType.Info);
		var existingGroups = GetGroupsByUuid(database.RootGroup);
		var createdGroups = new List<GroupAddition>();
		var warnedGroupIds = new HashSet<string>(StringComparer.Ordinal);
		foreach (var account in document.Accounts)
		{
			var linkedGroups = new Dictionary<string, PwGroup>(StringComparer.Ordinal);
			if (!ResolveCollections(account.Collections, account.Id, database.RootGroup, existingGroups, createdGroups,
				linkedGroups, warnedGroupIds, statusLogger)) return;

			foreach (var importedEntry in importedEntries)
			{
				if (!ReferenceEquals(importedEntry.Account, account)) continue;
				if (linkedGroups.TryGetValue(importedEntry.ItemId, out var group))
					importedEntry.TargetGroup = group;
			}
		}

		foreach (var addition in createdGroups)
		{
			if (!statusLogger.ContinueWork()) return;
			addition.Parent.AddGroup(addition.Group, true);
		}
		foreach (var importedEntry in importedEntries)
		{
			if (!statusLogger.ContinueWork()) return;
			importedEntry.TargetGroup.AddEntry(importedEntry.Entry, true);
		}
		statusLogger.SetText($"Imported {itemsRead} {itemLabel} from {document.Accounts.Length} {accountLabel}.", LogStatusType.Info);
		statusLogger.EndLogging();
	}

	private static CxfHeader ParseDocument(Dictionary<string, object> root, IStatusLogger statusLogger)
	{
		var version = AsObject(GetValue(root, "version"), "version");
		var accounts = AsArray(GetValue(root, "accounts"), "accounts");
		var parsedAccounts = new List<CxfAccount>();
		for (int accountIndex = 0; accountIndex < accounts.Length; accountIndex++)
		{
			try
			{
				parsedAccounts.Add(ParseAccount(accounts[accountIndex], accountIndex, statusLogger));
			}
			catch (Exception ex) when (IsMalformedDataException(ex))
			{
				SkipMalformedAccount(statusLogger, accountIndex + 1, ex);
			}
		}

		return new CxfHeader
		{
			Version = new CxfVersion
			{
				Major = GetInt32(version, "major"),
				Minor = GetInt32(version, "minor"),
			},
			ExporterRpId = GetString(root, "exporterRpId"),
			ExporterDisplayName = GetString(root, "exporterDisplayName"),
			Timestamp = GetInt64(root, "timestamp"),
			Accounts = parsedAccounts.ToArray(),
		};
	}

	private static CxfAccount ParseAccount(object value, int accountIndex, IStatusLogger statusLogger)
	{
		var account = AsObject(value, "account");
		var accountId = GetRequiredString(account, "id");
		if (string.IsNullOrWhiteSpace(accountId))
			throw new SerializationException("The CXF account ID must not be empty.");
		string username = GetRequiredString(account, "username");
		string email = GetRequiredString(account, "email");
		var collectionValues = AsArray(GetValue(account, "collections"), "account collections");
		var collections = ParseCollections(collectionValues, statusLogger, $"account #{accountIndex + 1}");
		var items = AsArray(GetValue(account, "items"), "account items");
		var parsedItems = new List<CxfItem>();
		for (int itemIndex = 0; itemIndex < items.Length; itemIndex++)
		{
			try
			{
				var item = AsObject(items[itemIndex], "item");
				var credentialValues = GetValue(item, "credentials");
				var credentialArray = credentialValues == null ? Array.Empty<object>() : AsArray(credentialValues, "credentials");
				var credentials = new List<CxfCredential>();
				string itemName = GetString(item, "title") ?? GetString(item, "id") ?? $"#{itemIndex + 1}";
				for (int credentialIndex = 0; credentialIndex < credentialArray.Length; credentialIndex++)
				{
					try
					{
						var credential = ParseCredential(credentialArray[credentialIndex]);
						if (credential != null) credentials.Add(credential);
					}
					catch (Exception ex) when (IsMalformedDataException(ex))
					{
						SkipMalformedCredential(statusLogger, itemName, credentialIndex + 1, ex);
					}
				}

				parsedItems.Add(new CxfItem
				{
					Id = GetString(item, "id"),
					CreationAt = GetNullableInt64(item, "creationAt"),
					ModifiedAt = GetNullableInt64(item, "modifiedAt"),
					Title = GetString(item, "title"),
					Subtitle = GetString(item, "subtitle"),
					Scope = ParseCredentialScope(GetValue(item, "scope")),
					Credentials = credentials.ToArray(),
					Tags = GetStringArray(item, "tags", "item tags"),
				});
			}
			catch (Exception ex) when (IsMalformedDataException(ex))
			{
				SkipMalformedItem(statusLogger, $"#{itemIndex + 1}", ex);
			}
		}

		return new CxfAccount
		{
			Id = accountId,
			Username = username,
			Email = email,
			Collections = collections,
			Items = parsedItems.ToArray(),
		};
	}

	private static CxfCollection[] ParseCollections(object[] values, IStatusLogger statusLogger, string parentName)
	{
		var collections = new List<CxfCollection>();
		for (int i = 0; i < values.Length; i++)
		{
			string collectionName = $"{parentName}/collection #{i + 1}";
			try
			{
				collections.Add(ParseCollection(values[i], statusLogger, collectionName));
			}
			catch (Exception ex) when (IsMalformedDataException(ex))
			{
				SkipMalformedCollection(statusLogger, collectionName, ex);
			}
		}
		return collections.ToArray();
	}

	private static bool IsMalformedDataException(Exception exception) =>
		exception is SerializationException || exception is InvalidOperationException
		|| exception is ArgumentException || exception is InvalidDataException || exception is FormatException;

	private static CxfCredential ParseCredential(object value)
	{
		var credential = AsObject(value, "credential");
		var type = GetString(credential, "type");
		if (string.Equals(type, "basic-auth", StringComparison.Ordinal))
		{
			return new CxfBasicAuth
			{
				Type = type,
				Username = ParseEditableField(GetValue(credential, "username"), "username", "string"),
				Password = ParseEditableField(GetValue(credential, "password"), "password", "concealed-string"),
			};
		}

		if (string.Equals(type, "passkey", StringComparison.Ordinal))
		{
			return new CxfPasskey
			{
				Type = type,
				CredentialId = GetString(credential, "credentialId"),
				RpId = GetString(credential, "rpId"),
				Username = GetString(credential, "username"),
				UserDisplayName = GetString(credential, "userDisplayName"),
				UserHandle = GetString(credential, "userHandle"),
				Key = GetString(credential, "key"),
			};
		}

		if (string.Equals(type, "totp", StringComparison.Ordinal))
			return ParseTotp(credential, type);

		if (string.Equals(type, "custom-fields", StringComparison.Ordinal))
			return ParseCustomFields(credential, type);

		if (string.Equals(type, "note", StringComparison.Ordinal))
			return new CxfNote
			{
				Type = type,
				Content = ParseEditableField(GetValue(credential, "content"), "note content", "string"),
			};

		return null;
	}

	private static CxfCustomFields ParseCustomFields(Dictionary<string, object> credential, string type)
	{
		string id = GetString(credential, "id");
		if (id != null) ValidateBase64Url(id, "custom-fields ID");
		var fieldValues = AsArray(GetValue(credential, "fields"), "custom fields");
		var fields = new List<CxfEditableField>();
		foreach (object fieldValue in fieldValues)
		{
			var field = AsObject(fieldValue, "custom field");
			string fieldType = GetRequiredString(field, "fieldType");
			if (!IsSupportedCustomFieldType(fieldType)) continue;

			string fieldId = GetString(field, "id");
			if (fieldId != null) ValidateBase64Url(fieldId, "custom field ID");
			fields.Add(new CxfEditableField
			{
				Id = fieldId,
				FieldType = fieldType,
				Value = GetRequiredString(field, "value"),
				Label = GetString(field, "label"),
			});
		}

		return new CxfCustomFields
		{
			Type = type,
			Id = id,
			Label = GetString(credential, "label"),
			Fields = fields.ToArray(),
		};
	}

	private static bool IsSupportedCustomFieldType(string fieldType) =>
		string.Equals(fieldType, "string", StringComparison.Ordinal)
		|| string.Equals(fieldType, "concealed-string", StringComparison.Ordinal)
		|| string.Equals(fieldType, "email", StringComparison.Ordinal)
		|| string.Equals(fieldType, "number", StringComparison.Ordinal)
		|| string.Equals(fieldType, "boolean", StringComparison.Ordinal)
		|| string.Equals(fieldType, "date", StringComparison.Ordinal)
		|| string.Equals(fieldType, "year-month", StringComparison.Ordinal)
		|| string.Equals(fieldType, "wifi-network-security-type", StringComparison.Ordinal)
		|| string.Equals(fieldType, "country-code", StringComparison.Ordinal)
		|| string.Equals(fieldType, "subdivision-code", StringComparison.Ordinal);

	private static CxfTotp ParseTotp(Dictionary<string, object> credential, string type)
	{
		string secret = GetRequiredString(credential, "secret");
		long period = GetInt64(credential, "period");
		long digits = GetInt64(credential, "digits");
		string algorithm = GetRequiredString(credential, "algorithm");
		if (period < 1 || period > ushort.MaxValue)
			throw new SerializationException("The CXF TOTP period must be between 1 and 65535.");
		if (digits < 1 || digits > 8)
			throw new SerializationException("The CXF TOTP digits must be between 1 and 8.");

		string keepassAlgorithm;
		if (string.Equals(algorithm, "sha1", StringComparison.OrdinalIgnoreCase))
			keepassAlgorithm = "HMAC-SHA-1";
		else if (string.Equals(algorithm, "sha256", StringComparison.OrdinalIgnoreCase))
			keepassAlgorithm = "HMAC-SHA-256";
		else if (string.Equals(algorithm, "sha512", StringComparison.OrdinalIgnoreCase))
			keepassAlgorithm = "HMAC-SHA-512";
		else
			throw new SerializationException("The CXF TOTP algorithm is not supported.");

		return new CxfTotp
		{
			Type = type,
			Secret = secret,
			Period = (ushort)period,
			Digits = (ushort)digits,
			Username = GetString(credential, "username"),
			Algorithm = keepassAlgorithm,
			Issuer = GetString(credential, "issuer"),
		};
	}

	private static CxfEditableField ParseEditableField(object value, string name, string expectedFieldType)
	{
		if (value == null) return null;
		var field = AsObject(value, $"editable field '{name}'");
		string fieldType = GetRequiredString(field, "fieldType");
		if (!string.Equals(fieldType, expectedFieldType, StringComparison.Ordinal))
			throw new SerializationException($"The CXF editable field '{name}' fieldType must be '{expectedFieldType}'.");
		string id = GetString(field, "id");
		if (id != null) ValidateBase64Url(id, $"editable field '{name}' ID");
		return new CxfEditableField
		{
			Id = id,
			FieldType = fieldType,
			Value = GetRequiredString(field, "value"),
			Label = GetString(field, "label"),
		};
	}

	private static CxfCredentialScope ParseCredentialScope(object value)
	{
		if (value == null) return null;
		var scope = AsObject(value, "credential scope");
		return new CxfCredentialScope
		{
			Urls = GetStringArray(scope, "urls", "credential scope URLs"),
			AndroidApps = GetAndroidApps(scope),
		};
	}

	private static CxfAndroidAppId[] GetAndroidApps(Dictionary<string, object> scope)
	{
		object value = GetValue(scope, "androidApps");
		if (value == null) return Array.Empty<CxfAndroidAppId>();
		var array = AsArray(value, "credential scope Android apps");
		var apps = new CxfAndroidAppId[array.Length];
		for (int i = 0; i < array.Length; i++)
		{
			var app = AsObject(array[i], "credential scope Android app");
			object certificateValue = GetValue(app, "certificate");
			CxfAndroidAppCertificateFingerprint certificate = null;
			if (certificateValue != null)
			{
				var certificateObject = AsObject(certificateValue, "Android app certificate");
				string fingerprint = GetRequiredString(certificateObject, "fingerprint");
				ValidateBase64Url(fingerprint, "Android app certificate fingerprint");
				certificate = new CxfAndroidAppCertificateFingerprint
				{
					Fingerprint = fingerprint,
					HashAlg = GetRequiredString(certificateObject, "hashAlg"),
				};
			}

			apps[i] = new CxfAndroidAppId
			{
				BundleId = GetRequiredString(app, "bundleId"),
				Certificate = certificate,
				Name = GetString(app, "name"),
			};
		}
		return apps;
	}

	private static string[] GetStringArray(Dictionary<string, object> value, string name, string description)
	{
		object arrayValue = GetValue(value, name);
		if (arrayValue == null) return Array.Empty<string>();
		var array = AsArray(arrayValue, description);
		var strings = new string[array.Length];
		for (int i = 0; i < array.Length; i++)
		{
			if (!(array[i] is string text))
				throw new SerializationException($"The CXF {description} must contain only strings.");
			strings[i] = text;
		}
		return strings;
	}

	private static CxfCollection ParseCollection(object value, IStatusLogger statusLogger, string collectionName)
	{
		var collection = AsObject(value, "collection");
		string id = GetRequiredString(collection, "id");
		if (string.IsNullOrWhiteSpace(id))
			throw new SerializationException("The CXF collection ID must not be empty.");
		string title = GetRequiredString(collection, "title");
		var linkedItems = AsArray(GetValue(collection, "items"), "collection items");
		var parsedLinkedItems = new CxfLinkedItem[linkedItems.Length];
		for (int i = 0; i < linkedItems.Length; i++)
		{
			var linkedItem = AsObject(linkedItems[i], "linked item");
			string itemId = GetRequiredString(linkedItem, "item");
			if (string.IsNullOrWhiteSpace(itemId))
				throw new SerializationException("The CXF linked item ID must not be empty.");
			parsedLinkedItems[i] = new CxfLinkedItem
			{
				Item = itemId,
				Account = GetString(linkedItem, "account"),
			};
		}

		var subCollectionsValue = GetValue(collection, "subCollections");
		var subCollectionValues = subCollectionsValue == null
			? Array.Empty<object>()
			: AsArray(subCollectionsValue, "sub-collections");
		var subCollections = ParseCollections(subCollectionValues, statusLogger, collectionName);

		long? creationAt = GetNullableInt64(collection, "creationAt");
		long? modifiedAt = GetNullableInt64(collection, "modifiedAt");
		if (creationAt < 0 || modifiedAt < 0)
			throw new SerializationException("The CXF collection timestamps must not be negative.");
		long maxUnixTime = DateTimeOffset.MaxValue.ToUnixTimeSeconds();
		if ((creationAt.HasValue && creationAt.Value > maxUnixTime)
			|| (modifiedAt.HasValue && modifiedAt.Value > maxUnixTime))
			throw new SerializationException("The CXF collection timestamp is outside the supported date range.");
		return new CxfCollection
		{
			Id = id,
			CreationAt = creationAt,
			ModifiedAt = modifiedAt,
			Title = title,
			Subtitle = GetString(collection, "subtitle"),
			Items = parsedLinkedItems,
			SubCollections = subCollections,
		};
	}

	private static Dictionary<string, object> AsObject(object value, string name) =>
		value as Dictionary<string, object>
		?? throw new SerializationException($"The CXF {name} must be a JSON object.");

	private static object[] AsArray(object value, string name) =>
		value as object[]
		?? throw new SerializationException($"The CXF {name} must be a JSON array.");

	private static object GetValue(Dictionary<string, object> value, string name) =>
		value.TryGetValue(name, out var result) ? result : null;

	private static string GetString(Dictionary<string, object> value, string name)
	{
		object result = GetValue(value, name);
		if (result == null) return null;
		if (result is string text) return text;
		throw new SerializationException($"The CXF field '{name}' must be a string.");
	}

	private static string GetRequiredString(Dictionary<string, object> value, string name)
	{
		if (!value.ContainsKey(name))
			throw new SerializationException($"The CXF account is missing the required '{name}' field.");
		return GetString(value, name)
			?? throw new SerializationException($"The CXF account field '{name}' must not be null.");
	}

	private static int GetInt32(Dictionary<string, object> value, string name)
	{
		long result = GetInt64(value, name);
		if (result < int.MinValue || result > int.MaxValue)
			throw new SerializationException($"The CXF field '{name}' is out of range.");
		return (int)result;
	}

	private static long GetInt64(Dictionary<string, object> value, string name)
	{
		object result = GetValue(value, name);
		if (result is int int32) return int32;
		if (result is long int64) return int64;
		if (result is decimal decimalValue && decimal.Truncate(decimalValue) == decimalValue
			&& decimalValue >= long.MinValue && decimalValue <= long.MaxValue)
			return (long)decimalValue;
		throw new SerializationException($"The CXF field '{name}' must be an integer.");
	}

	private static long? GetNullableInt64(Dictionary<string, object> value, string name)
	{
		return GetValue(value, name) == null ? (long?)null : GetInt64(value, name);
	}

	private static void ValidateHeader(CxfHeader document)
	{
		if (document?.Version == null)
			throw new SerializationException("The CXF document has no version information.");
		if (document.Version.Major != 1)
			throw new SerializationException($"CXF major version {document.Version.Major} is not supported.");
		if (string.IsNullOrWhiteSpace(document.ExporterRpId)
			|| string.IsNullOrWhiteSpace(document.ExporterDisplayName)
			|| document.Timestamp <= 0)
			throw new SerializationException("The CXF document is missing required exporter metadata.");
		if (document.Accounts == null)
			throw new SerializationException("The CXF document has no accounts array.");
	}

	private static PwEntry CreateItemEntry(CxfItem item, bool useItemUuid)
	{
		if (string.IsNullOrWhiteSpace(item.Id))
			throw new InvalidDataException("A CXF item has no ID.");
		if (item.Title == null)
			throw new InvalidDataException("A CXF item has no title.");

		var entry = new PwEntry(true, true);
		if (useItemUuid && TryGetItemUuid(item.Id, out var itemUuid))
			entry.Uuid = itemUuid;
		entry.Strings.Set(PwDefs.TitleField, new ProtectedString(false, item.Title));
		entry.Strings.Set(PwDefs.NotesField, ProtectedString.Empty);
		entry.Strings.Set(PwDefs.UrlField, new ProtectedString(false,
			item.Scope?.Urls != null && item.Scope.Urls.Length > 0 ? item.Scope.Urls[0] : string.Empty));
		if (item.Scope?.AndroidApps != null)
		{
			for (int i = 0; i < item.Scope.AndroidApps.Length; i++)
				entry.Strings.Set(FieldAndroidApp + (i + 1).ToString(System.Globalization.CultureInfo.InvariantCulture),
					new ProtectedString(false, item.Scope.AndroidApps[i].BundleId));
		}
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false, string.Empty));
		entry.Strings.Set(PwDefs.PasswordField, ProtectedString.EmptyEx);
		foreach (string tag in item.Tags)
			entry.AddTag(tag);
		if (item.CreationAt.HasValue)
		{
			if (item.CreationAt.Value < 0) throw new InvalidDataException("The CXF item creation time is invalid.");
			entry.CreationTime = DateTimeOffset.FromUnixTimeSeconds(item.CreationAt.Value).UtcDateTime;
		}
		if (item.ModifiedAt.HasValue)
		{
			if (item.ModifiedAt.Value < 0) throw new InvalidDataException("The CXF item modification time is invalid.");
			entry.LastModificationTime = DateTimeOffset.FromUnixTimeSeconds(item.ModifiedAt.Value).UtcDateTime;
		}
		return entry;
	}

	private static void ValidateCredentialForImport(CxfCredential credential)
	{
		if (credential is CxfTotp totp)
		{
			byte[] secret = null;
			try
			{
				secret = CxfEncoding.DecodeBase32(totp.Secret);
				if (secret.Length == 0)
					throw new InvalidDataException("A CXF TOTP secret is empty.");
				totp.Secret = CxfEncoding.EncodeBase32(secret);
			}
			catch (FormatException ex)
			{
				throw new InvalidDataException("A CXF TOTP secret is not valid RFC 4648 base32.", ex);
			}
			catch (ArgumentException ex)
			{
				throw new InvalidDataException("A CXF TOTP secret is not valid RFC 4648 base32.", ex);
			}
			finally
			{
				if (secret != null) MemUtil.ZeroByteArray(secret);
			}
		}
		else if (credential is CxfPasskey passkey)
		{
			if (string.IsNullOrWhiteSpace(passkey.CredentialId))
				throw new InvalidDataException("A CXF passkey has no credential ID.");
			if (string.IsNullOrWhiteSpace(passkey.RpId))
				throw new InvalidDataException("A CXF passkey has no relying party ID.");
			if (passkey.Username == null || passkey.UserDisplayName == null
				|| passkey.UserHandle == null || string.IsNullOrEmpty(passkey.Key))
				throw new InvalidDataException("A CXF passkey is missing required fields.");

			ValidateBase64Url(passkey.CredentialId, "credential ID");
			ValidateBase64Url(passkey.UserHandle, "user handle");
			byte[] privateKey = DecodeBase64Url(passkey.Key, "private key");
			try
			{
				ValidatePkcs8PrivateKey(privateKey);
				passkey.Key = EncodePkcs8Pem(privateKey);
			}
			finally
			{
				MemUtil.ZeroByteArray(privateKey);
			}
		}
	}

	private static void AddBasicAuth(PwEntry entry, CxfBasicAuth basicAuth)
	{
		entry.Strings.Set(PwDefs.UserNameField, new ProtectedString(false,
			basicAuth.Username?.Value ?? string.Empty));
		string password = basicAuth.Password?.Value;
		entry.Strings.Set(PwDefs.PasswordField, string.IsNullOrEmpty(password)
			? ProtectedString.EmptyEx
			: new ProtectedString(true, password));
	}

	private static void AddCustomFields(PwEntry entry, CxfCustomFields customFields)
	{
		int unnamedFieldIndex = 0;
		foreach (var field in customFields.Fields)
		{
			string baseName = string.IsNullOrWhiteSpace(field.Label)
				? "CustomField" + (++unnamedFieldIndex).ToString(System.Globalization.CultureInfo.InvariantCulture)
				: field.Label;
			string name = baseName;
			for (int duplicate = 2; entry.Strings.Exists(name); duplicate++)
				name = baseName + " (" + duplicate.ToString(System.Globalization.CultureInfo.InvariantCulture) + ")";

			bool isProtected = string.Equals(field.FieldType, "concealed-string", StringComparison.Ordinal);
			entry.Strings.Set(name, new ProtectedString(isProtected, field.Value));
		}
	}

	private static void AddNotes(PwEntry entry, CxfNote[] notes)
	{
		string value = string.Join(Environment.NewLine + "---" + Environment.NewLine,
			notes.Select(note => note.Content.Value));
		entry.Strings.Set(PwDefs.NotesField, new ProtectedString(false, value));
	}

	private static void AddTotp(PwEntry entry, CxfTotp credential)
	{
		entry.Strings.Set(FieldTotpSecretBase32, new ProtectedString(true, credential.Secret));
		entry.Strings.Set(FieldTotpLength, new ProtectedString(false,
			credential.Digits.ToString(System.Globalization.CultureInfo.InvariantCulture)));
		entry.Strings.Set(FieldTotpPeriod, new ProtectedString(false,
			credential.Period.ToString(System.Globalization.CultureInfo.InvariantCulture)));
		entry.Strings.Set(FieldTotpAlgorithm, new ProtectedString(false, credential.Algorithm));
		entry.Strings.Set(FieldTotpUsername, new ProtectedString(false, credential.Username ?? string.Empty));
		entry.Strings.Set(FieldTotpIssuer, new ProtectedString(false, credential.Issuer ?? string.Empty));
	}

	private static void AddPasskey(PwEntry entry, CxfPasskey credential)
	{
		entry.Strings.Set(FieldPasskeyCredentialId, new ProtectedString(true, credential.CredentialId));
		entry.Strings.Set(FieldPasskeyPrivateKey, new ProtectedString(true, credential.Key));
		entry.Strings.Set(FieldPasskeyRelyingParty, new ProtectedString(false, credential.RpId));
		entry.Strings.Set(FieldPasskeyUserHandle, new ProtectedString(true, credential.UserHandle));
		entry.Strings.Set(FieldPasskeyUsername, new ProtectedString(false, credential.Username));
		entry.IconId = PwIcon.MultiKeys;
	}

	private static bool TryGetItemUuid(string value, out PwUuid uuid)
	{
		uuid = null;
		if (string.IsNullOrEmpty(value)) return false;

		byte[] bytes = null;
		try
		{
			bytes = DecodeBase64Url(value, "item ID");
			if (bytes.Length != 16) return false;
			var parsedUuid = new PwUuid(bytes);
			if (parsedUuid.IsZero) return false;
			uuid = parsedUuid;
			return true;
		}
		catch (InvalidDataException)
		{
			return false;
		}
		finally
		{
			if (bytes != null) MemUtil.ZeroByteArray(bytes);
		}
	}

	private static Dictionary<string, PwGroup> GetGroupsByUuid(PwGroup rootGroup)
	{
		var groups = new Dictionary<string, PwGroup>(StringComparer.Ordinal)
		{
			[ToBase64Url(rootGroup.Uuid.UuidBytes)] = rootGroup,
		};
		var descendants = rootGroup.GetGroups(true);
		for (uint i = 0; i < descendants.UCount; i++)
		{
			var group = descendants.GetAt(i);
			string id = ToBase64Url(group.Uuid.UuidBytes);
			if (!groups.ContainsKey(id)) groups.Add(id, group);
		}
		return groups;
	}

	private static bool ResolveCollections(CxfCollection[] collections, string accountId, PwGroup parentGroup,
		Dictionary<string, PwGroup> groupsByUuid, List<GroupAddition> createdGroups,
		Dictionary<string, PwGroup> linkedGroups, HashSet<string> warnedGroupIds, IStatusLogger statusLogger)
	{
		foreach (var collection in collections)
		{
			if (!statusLogger.ContinueWork()) return false;
			byte[] uuidBytes = null;
			PwGroup group;
			try
			{
				try
				{
					uuidBytes = DecodeBase64Url(collection.Id, "collection ID");
				}
				catch (InvalidDataException)
				{
				}
				bool hasKeePassUuid = uuidBytes != null && uuidBytes.Length == 16 && !new PwUuid(uuidBytes).IsZero;
				string canonicalId = hasKeePassUuid ? ToBase64Url(uuidBytes) : null;
				if (hasKeePassUuid && groupsByUuid.TryGetValue(canonicalId, out group))
				{
					if (warnedGroupIds.Add(canonicalId))
						statusLogger.SetText($"A KeePass group with collection ID '{canonicalId}' already exists; it was reused without changing its title or other properties.", LogStatusType.Warning);
				}
				else
				{
					group = new PwGroup(true, true)
					{
						Name = collection.Title,
						Notes = collection.Subtitle ?? string.Empty,
					};
					if (hasKeePassUuid)
					{
						group.Uuid = new PwUuid(uuidBytes);
						groupsByUuid.Add(canonicalId, group);
					}
					if (collection.CreationAt.HasValue)
						group.CreationTime = DateTimeOffset.FromUnixTimeSeconds(collection.CreationAt.Value).UtcDateTime;
					if (collection.ModifiedAt.HasValue)
						group.LastModificationTime = DateTimeOffset.FromUnixTimeSeconds(collection.ModifiedAt.Value).UtcDateTime;
					createdGroups.Add(new GroupAddition { Parent = parentGroup, Group = group });
				}

				foreach (var linkedItem in collection.Items)
				{
					if (linkedItem.Account != null
						&& !string.Equals(linkedItem.Account, accountId, StringComparison.Ordinal)) continue;
					if (!linkedGroups.ContainsKey(linkedItem.Item))
						linkedGroups.Add(linkedItem.Item, group);
				}
			}
			finally
			{
				if (uuidBytes != null) MemUtil.ZeroByteArray(uuidBytes);
			}

			if (!ResolveCollections(collection.SubCollections, accountId, group, groupsByUuid, createdGroups,
				linkedGroups, warnedGroupIds, statusLogger)) return false;
		}
		return true;
	}

	private static string ToBase64Url(byte[] value) =>
		Convert.ToBase64String(value).TrimEnd('=').Replace('+', '-').Replace('/', '_');

	private static void ValidateBase64Url(string value, string description)
	{
		byte[] decoded = DecodeBase64Url(value, description);
		MemUtil.ZeroByteArray(decoded);
	}

	private static byte[] DecodeBase64Url(string value, string description)
	{
		if (string.IsNullOrEmpty(value))
			throw new InvalidDataException($"The CXF {description} is empty.");

		int paddingStart = value.IndexOf('=');
		int dataLength = paddingStart < 0 ? value.Length : paddingStart;
		int paddingLength = value.Length - dataLength;
		if (paddingLength > 2)
			throw new InvalidDataException($"The CXF {description} is not valid base64url.");
		if (paddingStart >= 0)
			for (int i = paddingStart; i < value.Length; i++)
				if (value[i] != '=')
					throw new InvalidDataException($"The CXF {description} is not valid base64url.");
		for (int i = 0; i < dataLength; i++)
		{
			char c = value[i];
			if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
				throw new InvalidDataException($"The CXF {description} is not valid base64url.");
		}
		if (dataLength % 4 == 1 || (paddingLength != 0 && value.Length % 4 != 0))
			throw new InvalidDataException($"The CXF {description} is not valid base64url.");

		string base64 = value.Substring(0, dataLength).Replace('-', '+').Replace('_', '/')
			+ new string('=', (4 - dataLength % 4) % 4);
		try
		{
			return Convert.FromBase64String(base64);
		}
		catch (FormatException ex)
		{
			throw new InvalidDataException($"The CXF {description} is not valid base64url.", ex);
		}
	}

	private static void ValidatePkcs8PrivateKey(byte[] data)
	{
		int offset = 0;
		int outerEnd = ReadDerElement(data, ref offset, 0x30);
		if (outerEnd != data.Length)
			throw new InvalidDataException("The CXF passkey key has trailing DER data.");

		int versionEnd = ReadDerElement(data, ref offset, 0x02);
		if (versionEnd - offset != 1 || (data[offset] != 0 && data[offset] != 1))
			throw new InvalidDataException("The CXF passkey key has an invalid PKCS#8 version.");
		offset = versionEnd;

		int algorithmEnd = ReadDerElement(data, ref offset, 0x30);
		int oidEnd = ReadDerElement(data, ref offset, 0x06);
		if (oidEnd == offset || oidEnd > algorithmEnd)
			throw new InvalidDataException("The CXF passkey key has an invalid algorithm identifier.");
		ValidateDerObjectIdentifier(data, offset, oidEnd);
		offset = oidEnd;
		if (offset < algorithmEnd)
		{
			byte parameterTag = data[offset];
			if (parameterTag != 0x05 && parameterTag != 0x06 && parameterTag != 0x30)
				throw new InvalidDataException("The CXF passkey key has an invalid algorithm parameter.");
			int parameterEnd = ReadDerElement(data, ref offset, parameterTag);
			if (parameterTag == 0x05 && parameterEnd != offset)
				throw new InvalidDataException("The CXF passkey key has an invalid algorithm parameter.");
			if (parameterTag == 0x06)
				ValidateDerObjectIdentifier(data, offset, parameterEnd);
			offset = parameterEnd;
		}
		if (offset != algorithmEnd)
			throw new InvalidDataException("The CXF passkey key has an invalid algorithm identifier.");

		int privateKeyEnd = ReadDerElement(data, ref offset, 0x04);
		if (privateKeyEnd == offset)
			throw new InvalidDataException("The CXF passkey key is empty.");
		offset = privateKeyEnd;
		while (offset < outerEnd)
		{
			byte tag = data[offset];
			if (tag != 0xA0 && tag != 0x81)
				throw new InvalidDataException("The CXF passkey key has invalid PKCS#8 data.");
			offset = ReadDerElement(data, ref offset, tag);
		}
		if (offset != outerEnd)
			throw new InvalidDataException("The CXF passkey key has invalid PKCS#8 data.");
	}

	private static int ReadDerElement(byte[] data, ref int offset, byte expectedTag)
	{
		if (offset >= data.Length || data[offset++] != expectedTag || offset >= data.Length)
			throw new InvalidDataException("The CXF passkey key has invalid DER encoding.");

		int firstLength = data[offset++];
		int length;
		if ((firstLength & 0x80) == 0)
		{
			length = firstLength;
		}
		else
		{
			int lengthBytes = firstLength & 0x7f;
			if (lengthBytes == 0 || lengthBytes > 4 || offset + lengthBytes > data.Length || data[offset] == 0)
				throw new InvalidDataException("The CXF passkey key has invalid DER length encoding.");
			length = 0;
			for (int i = 0; i < lengthBytes; i++)
			{
				if (length > (int.MaxValue - data[offset]) / 256)
					throw new InvalidDataException("The CXF passkey key has an oversized DER length.");
				length = (length << 8) | data[offset++];
			}
			if (length < 128)
				throw new InvalidDataException("The CXF passkey key has non-canonical DER length encoding.");
		}
		if (length < 0 || length > data.Length - offset)
			throw new InvalidDataException("The CXF passkey key is truncated.");
		int end = offset + length;
		if (expectedTag != 0x30 && expectedTag != 0x02 && expectedTag != 0x04 && expectedTag != 0x06
			&& expectedTag != 0xA0 && expectedTag != 0x81 && expectedTag != 0x05)
			throw new InvalidDataException("The CXF passkey key contains unsupported DER data.");
		return end;
	}

	private static void ValidateDerObjectIdentifier(byte[] data, int offset, int end)
	{
		if (offset >= end)
			throw new InvalidDataException("The CXF passkey key has an invalid algorithm identifier.");

		bool atSubidentifierStart = true;
		for (int i = offset; i < end; i++)
		{
			byte value = data[i];
			if (atSubidentifierStart && value == 0x80)
				throw new InvalidDataException("The CXF passkey key has an invalid algorithm identifier.");
			atSubidentifierStart = (value & 0x80) == 0;
		}
		if (!atSubidentifierStart)
			throw new InvalidDataException("The CXF passkey key has an invalid algorithm identifier.");
	}

	private static string EncodePkcs8Pem(byte[] der)
	{
		string base64 = Convert.ToBase64String(der);
		var pem = new StringBuilder("-----BEGIN PRIVATE KEY-----\r\n");
		for (int i = 0; i < base64.Length; i += 64)
			pem.Append(base64, i, Math.Min(64, base64.Length - i)).Append("\r\n");
		pem.Append("-----END PRIVATE KEY-----\r\n");
		return pem.ToString();
	}

	private sealed class ImportedEntry
	{
		internal CxfAccount Account { get; set; }
		internal string ItemId { get; set; }
		internal PwEntry Entry { get; set; }
		internal PwGroup TargetGroup { get; set; }
	}

	private sealed class GroupAddition
	{
		internal PwGroup Parent { get; set; }
		internal PwGroup Group { get; set; }
	}

	private static void ReportInvalidDocument(IStatusLogger statusLogger, Exception exception)
	{
		const string message = "The CXF file is malformed or contains unsupported data.";
		statusLogger.SetText($"{message}: {exception}", LogStatusType.Error);
	}

	private static void SkipMalformedAccount(IStatusLogger statusLogger, int accountIndex, Exception exception)
	{
		statusLogger.SetText($"Skipping malformed CXF account #{accountIndex}: {exception}", LogStatusType.Warning);
	}

	private static void SkipMalformedCollection(IStatusLogger statusLogger, string collectionName, Exception exception)
	{
		statusLogger.SetText($"Skipping malformed CXF collection '{collectionName}': {exception}", LogStatusType.Warning);
	}

	private static void SkipMalformedItem(IStatusLogger statusLogger, string itemName, Exception exception)
	{
		statusLogger.SetText($"Skipping malformed CXF item '{itemName}': {exception}", LogStatusType.Warning);
	}

	private static void SkipMalformedCredential(IStatusLogger statusLogger, string itemName, int credentialIndex, Exception exception)
	{
		statusLogger.SetText($"Skipping malformed credential #{credentialIndex} in CXF item '{itemName}': {exception}", LogStatusType.Warning);
	}
}
