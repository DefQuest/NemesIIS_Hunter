<%@ Page Language="C#" %>
<script runat="server">
  protected void Page_Load(object sender, EventArgs e) {
    if (Request.HttpMethod == "POST") {
      string u = Request.Form["u"] ?? ""; string p = Request.Form["p"] ?? "";
      string want = System.Configuration.ConfigurationManager.AppSettings["AdminPassword"] ?? "";
      if (string.Equals(u, "admin", StringComparison.OrdinalIgnoreCase) && p == want) {
        System.Web.Security.FormsAuthentication.RedirectFromLoginPage("admin", false);
        return;
      }
      Msg.Text = "Invalid username or password.";
    }
  }
</script>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Staff login - El Hawamdeya Community Portal</title><link rel="stylesheet" href="/css/site.css" /></head>
<body>
<header class="site-header"><div class="wrap"><a class="brand" href="/Default.aspx">El Hawamdeya <span>Community Portal</span></a><nav><a href="/Default.aspx">Home</a><a href="/About.aspx">About</a><a href="/Services.aspx">Services</a><a href="/News.aspx">News</a><a href="/Contact.aspx">Contact</a><a href="/ar/Default.aspx" lang="ar" dir="rtl">العربية</a><a href="/login.aspx">Staff login</a></nav></div></header>
<main class="wrap">
  <h1>Staff login</h1>
  <form method="post" action="/login.aspx" class="card login">
    <label>Username <input name="u" autocomplete="username" /></label>
    <label>Password <input name="p" type="password" autocomplete="current-password" /></label>
    <button type="submit">Sign in</button>
    <p class="error"><asp:Label ID="Msg" runat="server" /></p>
  </form>
</main>
<footer class="site-footer"><div class="wrap">El Hawamdeya Community Portal</div></footer>
</body>
</html>
