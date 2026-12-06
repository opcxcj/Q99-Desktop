using System.IO;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace Q99.Services.Security;

public sealed class LeakGuard
{
    private const string RulePrefix = "Q99_LeakGuard_";
    private const int NET_FW_ACTION_BLOCK = 0;
    private const int NET_FW_RULE_DIR_OUT = 2;
    private const int NET_FW_IP_PROTOCOL_TCP = 6;
    private const int NET_FW_IP_PROTOCOL_UDP = 17;
    private const int NET_FW_PROFILE2_ALL = 0x7FFFFFFF;

    public bool EnableDnsLeakBlock(string tunInterfaceName, Action<string>? log = null)
    {
        try
        {
            var physicalIfaces = NetworkInterface.GetAllNetworkInterfaces()
                .Where(nic =>
                    nic.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                    !string.Equals(nic.Name, tunInterfaceName, StringComparison.OrdinalIgnoreCase) &&
                    !nic.Name.StartsWith("Q99Tun", StringComparison.OrdinalIgnoreCase) &&
                    nic.OperationalStatus == OperationalStatus.Up)
                .Select(nic => (object)nic.Name)
                .ToArray();

            if (physicalIfaces.Length == 0)
            {
                CleanupStaleRules();
                return false;
            }

            object? policy = null;
            object? rules = null;
            try
            {
                policy = CreateFirewallPolicy();
                dynamic dynPolicy = policy;
                rules = dynPolicy.Rules;

                // آپدیت درجا بدون حذف قبلی تا در زمان تغییر شبکه هیچ شکاف زمانی بدون محافظت ایجاد نشود
                UpsertBlockRule(rules, $"{RulePrefix}DNS_UDP", NET_FW_IP_PROTOCOL_UDP, physicalIfaces);
                UpsertBlockRule(rules, $"{RulePrefix}DNS_TCP", NET_FW_IP_PROTOCOL_TCP, physicalIfaces);
                return true;
            }
            finally
            {
                ReleaseCom(rules);
                ReleaseCom(policy);
            }
        }
        catch (Exception ex)
        {
            CleanupStaleRules();
            log?.Invoke($"Warning: DNS firewall guard could not be applied ({ex.Message}).");
            return false;
        }
    }

    public void CleanupStaleRules()
    {
        object? policy = null;
        object? rules = null;

        try
        {
            policy = CreateFirewallPolicy();
            dynamic dynPolicy = policy;
            rules = dynPolicy.Rules;
            dynamic dynRules = rules;

            string[] knownNames = { $"{RulePrefix}DNS_UDP", $"{RulePrefix}DNS_TCP" };
            foreach (string name in knownNames)
            {
                for (int i = 0; i < 8; i++)
                {
                    object? existing = null;
                    try
                    {
                        existing = dynRules.Item(name);
                    }
                    catch
                    {
                        break;
                    }
                    finally
                    {
                        ReleaseCom(existing);
                    }

                    try { dynRules.Remove(name); }
                    catch { break; }
                }
            }
        }
        catch
        {
            // اگر سرویس فایروال ویندوز خاموش باشد خطا نمی‌اندازد
        }
        finally
        {
            ReleaseCom(rules);
            ReleaseCom(policy);
        }
    }

    private static void UpsertBlockRule(object rulesObj, string ruleName, int protocol, object[] interfaces)
    {
        dynamic dynRules = rulesObj;
        object? existing = null;
        try
        {
            existing = dynRules.Item(ruleName);
        }
        catch (FileNotFoundException)
        {
        }
        catch (COMException ex) when (ex.HResult == unchecked((int)0x80070002))
        {
        }

        if (existing != null)
        {
            try
            {
                dynamic rule = existing;
                rule.Description = "Q99 DNS & DoT leak prevention on physical adapters.";
                rule.Direction = NET_FW_RULE_DIR_OUT;
                rule.Action = NET_FW_ACTION_BLOCK;
                rule.Protocol = protocol;
                rule.RemotePorts = "53,853";
                rule.Interfaces = interfaces;
                rule.Profiles = NET_FW_PROFILE2_ALL;
                rule.Enabled = true;
                return;
            }
            finally
            {
                ReleaseCom(existing);
            }
        }

        AddBlockRule(rulesObj, ruleName, protocol, interfaces);
    }

    private static void AddBlockRule(object rulesObj, string ruleName, int protocol, object[] interfaces)
    {
        Type ruleType = Type.GetTypeFromProgID("HNetCfg.FWRule")
            ?? throw new PlatformNotSupportedException("HNetCfg.FWRule unavailable.");

        object? ruleObj = null;
        try
        {
            ruleObj = Activator.CreateInstance(ruleType)!;
            dynamic rule = ruleObj;
            rule.Name = ruleName;
            rule.Description = "Q99 DNS & DoT leak prevention on physical adapters.";
            rule.Direction = NET_FW_RULE_DIR_OUT;
            rule.Action = NET_FW_ACTION_BLOCK;
            rule.Protocol = protocol;
            rule.RemotePorts = "53,853";
            rule.Interfaces = interfaces;
            rule.Profiles = NET_FW_PROFILE2_ALL;
            rule.Enabled = true;

            ((dynamic)rulesObj).Add(rule);
        }
        finally
        {
            ReleaseCom(ruleObj);
        }
    }

    private static object CreateFirewallPolicy()
    {
        Type policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new PlatformNotSupportedException("HNetCfg.FwPolicy2 unavailable.");
        return Activator.CreateInstance(policyType)!;
    }

    private static void ReleaseCom(object? obj)
    {
        if (obj != null && Marshal.IsComObject(obj))
        {
            try { Marshal.FinalReleaseComObject(obj); } catch { }
        }
    }
}
