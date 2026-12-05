// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System.Runtime.Serialization;

namespace KeePassCXF;

[DataContract]
internal sealed class CxfHeader
{
	[DataMember(Name = "version", Order = 0)] public CxfVersion Version { get; set; }
	[DataMember(Name = "exporterRpId", Order = 1)] public string ExporterRpId { get; set; }
	[DataMember(Name = "exporterDisplayName", Order = 2)] public string ExporterDisplayName { get; set; }
	[DataMember(Name = "timestamp", Order = 3)] public long Timestamp { get; set; }
	[DataMember(Name = "accounts", Order = 4)] public CxfAccount[] Accounts { get; set; }
}

[DataContract]
internal sealed class CxfVersion
{
	[DataMember(Name = "major", Order = 0)] public int Major { get; set; }
	[DataMember(Name = "minor", Order = 1)] public int Minor { get; set; }
}

[DataContract]
internal sealed class CxfAccount
{
	[DataMember(Name = "id", Order = 0)] public string Id { get; set; }
	[DataMember(Name = "username", Order = 1)] public string Username { get; set; }
	[DataMember(Name = "email", Order = 2)] public string Email { get; set; }
	[DataMember(Name = "collections", Order = 3)] public CxfCollection[] Collections { get; set; }
	[DataMember(Name = "items", Order = 4)] public CxfItem[] Items { get; set; }
}

[DataContract]
internal sealed class CxfCollection
{
	[DataMember(Name = "id", Order = 0)] public string Id { get; set; }
	[DataMember(Name = "creationAt", Order = 1, EmitDefaultValue = false)] public long? CreationAt { get; set; }
	[DataMember(Name = "modifiedAt", Order = 2, EmitDefaultValue = false)] public long? ModifiedAt { get; set; }
	[DataMember(Name = "title", Order = 3)] public string Title { get; set; }
	[DataMember(Name = "subtitle", Order = 4, EmitDefaultValue = false)] public string Subtitle { get; set; }
	[DataMember(Name = "items", Order = 5)] public CxfLinkedItem[] Items { get; set; }
	[DataMember(Name = "subCollections", Order = 6, EmitDefaultValue = false)] public CxfCollection[] SubCollections { get; set; }
}

[DataContract]
internal sealed class CxfLinkedItem
{
	[DataMember(Name = "item", Order = 0)] public string Item { get; set; }
	[DataMember(Name = "account", Order = 1, EmitDefaultValue = false)] public string Account { get; set; }
}

[DataContract]
internal sealed class CxfItem
{
	[DataMember(Name = "id", Order = 0)] public string Id { get; set; }
	[DataMember(Name = "creationAt", Order = 1, EmitDefaultValue = false)] public long? CreationAt { get; set; }
	[DataMember(Name = "modifiedAt", Order = 2, EmitDefaultValue = false)] public long? ModifiedAt { get; set; }
	[DataMember(Name = "title", Order = 3)] public string Title { get; set; }
	[DataMember(Name = "subtitle", Order = 4, EmitDefaultValue = false)] public string Subtitle { get; set; }
	[DataMember(Name = "favorite", Order = 5, EmitDefaultValue = false)] public bool Favorite { get; set; }
	[DataMember(Name = "scope", Order = 6, EmitDefaultValue = false)] public CxfCredentialScope Scope { get; set; }
	[DataMember(Name = "credentials", Order = 7)] public CxfCredential[] Credentials { get; set; }
	[DataMember(Name = "tags", Order = 8, EmitDefaultValue = false)] public string[] Tags { get; set; }
}

[DataContract]
internal sealed class CxfCredentialScope
{
	[DataMember(Name = "urls", Order = 0)] public string[] Urls { get; set; }
	[DataMember(Name = "androidApps", Order = 1)] public CxfAndroidAppId[] AndroidApps { get; set; }
}

[DataContract]
internal sealed class CxfAndroidAppId
{
	[DataMember(Name = "bundleId", Order = 0)] public string BundleId { get; set; }
	[DataMember(Name = "certificate", Order = 1, EmitDefaultValue = false)] public CxfAndroidAppCertificateFingerprint Certificate { get; set; }
	[DataMember(Name = "name", Order = 2, EmitDefaultValue = false)] public string Name { get; set; }
}

[DataContract]
internal sealed class CxfAndroidAppCertificateFingerprint
{
	[DataMember(Name = "fingerprint", Order = 0)] public string Fingerprint { get; set; }
	[DataMember(Name = "hashAlg", Order = 1)] public string HashAlg { get; set; }
}

[DataContract]
[KnownType(typeof(CxfBasicAuth))]
[KnownType(typeof(CxfPasskey))]
[KnownType(typeof(CxfTotp))]
[KnownType(typeof(CxfCustomFields))]
[KnownType(typeof(CxfNote))]
internal abstract class CxfCredential
{
	[DataMember(Name = "type", Order = 0)] public string Type { get; set; }
}

[DataContract]
internal sealed class CxfBasicAuth : CxfCredential
{
	[DataMember(Name = "username", Order = 1, EmitDefaultValue = false)] public CxfEditableField Username { get; set; }
	[DataMember(Name = "password", Order = 2, EmitDefaultValue = false)] public CxfEditableField Password { get; set; }
}

[DataContract]
internal sealed class CxfPasskey : CxfCredential
{
	[DataMember(Name = "credentialId", Order = 1)] public string CredentialId { get; set; }
	[DataMember(Name = "rpId", Order = 2)] public string RpId { get; set; }
	[DataMember(Name = "username", Order = 3)] public string Username { get; set; }
	[DataMember(Name = "userDisplayName", Order = 4)] public string UserDisplayName { get; set; }
	[DataMember(Name = "userHandle", Order = 5)] public string UserHandle { get; set; }
	[DataMember(Name = "key", Order = 6)] public string Key { get; set; }
}

[DataContract]
internal sealed class CxfTotp : CxfCredential
{
	[DataMember(Name = "secret", Order = 1)] public string Secret { get; set; }
	[DataMember(Name = "period", Order = 2)] public ushort Period { get; set; }
	[DataMember(Name = "digits", Order = 3)] public ushort Digits { get; set; }
	[DataMember(Name = "username", Order = 4, EmitDefaultValue = false)] public string Username { get; set; }
	[DataMember(Name = "algorithm", Order = 5)] public string Algorithm { get; set; }
	[DataMember(Name = "issuer", Order = 6, EmitDefaultValue = false)] public string Issuer { get; set; }
}

[DataContract]
internal sealed class CxfCustomFields : CxfCredential
{
	[DataMember(Name = "id", Order = 1, EmitDefaultValue = false)] public string Id { get; set; }
	[DataMember(Name = "label", Order = 2, EmitDefaultValue = false)] public string Label { get; set; }
	[DataMember(Name = "fields", Order = 3)] public CxfEditableField[] Fields { get; set; }
}

[DataContract]
internal sealed class CxfNote : CxfCredential
{
	[DataMember(Name = "content", Order = 1)] public CxfEditableField Content { get; set; }
}

[DataContract]
internal sealed class CxfEditableField
{
	[DataMember(Name = "id", Order = 0, EmitDefaultValue = false)] public string Id { get; set; }
	[DataMember(Name = "fieldType", Order = 1)] public string FieldType { get; set; }
	[DataMember(Name = "value", Order = 2)] public string Value { get; set; }
	[DataMember(Name = "label", Order = 3, EmitDefaultValue = false)] public string Label { get; set; }
}
