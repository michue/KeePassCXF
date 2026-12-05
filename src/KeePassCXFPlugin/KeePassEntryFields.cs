// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
namespace KeePassCXF;

internal static class KeePassEntryFields
{
	internal const string FieldPasskeyCredentialId = "KPEX_PASSKEY_CREDENTIAL_ID";
	internal const string FieldPasskeyPrivateKey = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
	internal const string FieldPasskeyRelyingParty = "KPEX_PASSKEY_RELYING_PARTY";
	internal const string FieldPasskeyUserHandle = "KPEX_PASSKEY_USER_HANDLE";
	internal const string FieldPasskeyUsername = "KPEX_PASSKEY_USERNAME";
	internal const string FieldTotpSecret = "TimeOtp-Secret";
	internal const string FieldTotpSecretHex = "TimeOtp-Secret-Hex";
	internal const string FieldTotpSecretBase32 = "TimeOtp-Secret-Base32";
	internal const string FieldTotpSecretBase64 = "TimeOtp-Secret-Base64";
	internal const string FieldTotpLength = "TimeOtp-Length";
	internal const string FieldTotpPeriod = "TimeOtp-Period";
	internal const string FieldTotpAlgorithm = "TimeOtp-Algorithm";
	internal const string FieldTotpUsername = "TimeOtp-Username";
	internal const string FieldTotpIssuer = "TimeOtp-Issuer";
	internal const string FieldAndroidApp = "AndroidApp";
	internal const string FieldAndroidAppCertificate = "AndroidAppCertificate";
	internal const string FieldAndroidAppName = "AndroidAppName";
}
