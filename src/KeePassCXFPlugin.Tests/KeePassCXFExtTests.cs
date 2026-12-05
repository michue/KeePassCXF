// SPDX-FileCopyrightText: Copyright (C) 2026 Michael Hüpkes
// SPDX-License-Identifier: GPL-3.0-or-later
using System;
using System.Linq;
using System.Reflection;
using System.Resources;
using KeePass.App.Configuration;
using KeePass.DataExchange;
using KeePass.Ecas;
using KeePass.Forms;
using KeePass.Plugins;
using KeePass.UI;
using KeePass.Util;
using KeePassLib;
using KeePassLib.Cryptography.Cipher;
using KeePassLib.Cryptography.PasswordGenerator;
using KeePassLib.Keys;
using KeePassCXF;
using Xunit;

namespace KeePassCXFPlugin.Tests;

public class KeePassCXFExtTests
{
	[Fact]
	public void Initialize_WithoutHost_ReturnsFalse()
	{
		var plugin = new KeePassCXFExt();

		Assert.False(plugin.Initialize(null!));
	}

	[Fact]
	public void PluginManager_CreatesAndInitializesPluginInKeePass()
	{
		var packageVersion = Assembly.GetExecutingAssembly()
			.GetCustomAttributes<AssemblyMetadataAttribute>()
			.SingleOrDefault(attribute => attribute.Key == "KeePassTestVersion")?.Value;
		if (packageVersion != null)
		{
			var expectedVersion = Version.Parse(packageVersion);
			var actualVersion = typeof(Plugin).Assembly.GetName().Version!;
			Assert.Equal(new Version(expectedVersion.Major, expectedVersion.Minor, expectedVersion.Build),
				new Version(actualVersion.Major, actualVersion.Minor, actualVersion.Build));
		}
		InitializeKeePassConfig();

		var host = new TestPluginHost();
		var pluginManagerType = typeof(Plugin).Assembly.GetType("KeePass.Plugins.PluginManager", throwOnError: true)!;
		var createPlugin = pluginManagerType.GetMethod("CreatePluginInstance", BindingFlags.Static | BindingFlags.NonPublic)!;
		var plugin = (Plugin)createPlugin.Invoke(null, new object?[]
		{
			typeof(KeePassCXFExt).Assembly.Location,
			null
		})!;

		Assert.True(plugin.Initialize(host));
		var provider = host.FileFormatPool.Find("Client Exchange Format (CXF)");
		Assert.NotNull(provider);
		Assert.True(provider.SupportsImport);
		Assert.True(provider.SupportsExport);
	}

	private static void InitializeKeePassConfig()
	{
		var programType = typeof(Plugin).Assembly.GetType("KeePass.Program", throwOnError: true)!;
		var configField = programType.GetField("g_appConfig", BindingFlags.Static | BindingFlags.NonPublic)!;
		if (configField.GetValue(null) == null)
			configField.SetValue(null, Activator.CreateInstance(configField.FieldType, nonPublic: true));
	}

	private sealed class TestPluginHost : IPluginHost
	{
		public MainForm MainWindow => null!;
		public PwDatabase Database => null!;
		public CommandLineArgs CommandLineArgs => null!;
		public AceCustomConfig CustomConfig => null!;
		public CipherPool CipherPool => null!;
		public KeyProviderPool KeyProviderPool => null!;
		public KeyValidatorPool KeyValidatorPool => null!;
		public FileFormatPool FileFormatPool { get; } = new();
		public TempFilesPool TempFilesPool => null!;
		public EcasPool EcasPool => null!;
		public EcasTriggerSystem TriggerSystem => null!;
		public CustomPwGeneratorPool PwGeneratorPool => null!;
		public ColumnProviderPool ColumnProviderPool => null!;
		public ResourceManager Resources => null!;
	}
}
