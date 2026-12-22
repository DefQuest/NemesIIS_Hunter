<%@ Page Language="C#" %>
<%@ Import Namespace="System.IO" %>
<script runat="server">
  protected void Page_Load(object sender, EventArgs e) {
    if (!User.Identity.IsAuthenticated) { Response.Redirect("~/login.aspx", true); return; }
    if (!string.Equals(User.Identity.Name, "admin", StringComparison.OrdinalIgnoreCase)) {
      Response.StatusCode = 403; Response.Write("Forbidden"); Response.End(); return;
    }
    try {
      File.AppendAllText(@"C:\Lab\admin-access.log",
        DateTime.UtcNow.ToString("o") + " user=" + User.Identity.Name + " ip=" + Request.UserHostAddress +
        " ua=" + Request.UserAgent + " url=" + Request.RawUrl + "\r\n");
    } catch { }
    Response.ContentType = "text/plain";
    Response.Write("ELHAWAMDEYA ADMIN CONSOLE\n");
    Response.Write("authenticated=" + User.Identity.Name + "\n");
    Response.Write("utc=" + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss") + "\n");
  }
</script>
