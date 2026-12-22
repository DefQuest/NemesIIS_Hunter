<%@ Page Language="C#" %>
<script runat="server">
  string Q;
  protected void Page_Load(object sender, EventArgs e) { Q = Request.QueryString["q"] ?? ""; }
</script>
<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" /><title>Search - El Hawamdeya Community Portal</title><link rel="stylesheet" href="/css/site.css" /></head>
<body>
<header class="site-header"><div class="wrap"><a class="brand" href="/Default.aspx">El Hawamdeya <span>Community Portal</span></a><nav><a href="/Default.aspx">Home</a><a href="/About.aspx">About</a><a href="/Services.aspx">Services</a><a href="/News.aspx">News</a><a href="/Contact.aspx">Contact</a><a href="/ar/Default.aspx" lang="ar" dir="rtl">العربية</a><a href="/login.aspx">Staff login</a></nav></div></header>
<main class="wrap">
  <h1>Search</h1>
  <form class="search" action="/Search.aspx" method="get"><input type="search" name="q" value="<%= Server.HtmlEncode(Q) %>" aria-label="Search the site" /><button type="submit">Search</button></form>
  <% if (string.IsNullOrWhiteSpace(Q)) { %><p>Enter one or more words to search the portal.</p><% } else { %><p>No results were found for <strong><%= Server.HtmlEncode(Q) %></strong>. Try a shorter term.</p><% } %>
</main>
<footer class="site-footer"><div class="wrap">El Hawamdeya Community Portal</div></footer>
</body>
</html>
