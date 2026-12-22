<%@ Page Language="C#" %>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>El Hawamdeya Community Portal</title>
<link rel="stylesheet" href="/css/site.css" />
</head>
<body>
<header class="site-header">
  <div class="wrap">
    <a class="brand" href="/Default.aspx">El Hawamdeya <span>Community Portal</span></a>
    <nav>
      <a href="/Default.aspx">Home</a>
      <a href="/About.aspx">About</a>
      <a href="/Services.aspx">Services</a>
      <a href="/News.aspx">News</a>
      <a href="/Contact.aspx">Contact</a>
      <a href="/ar/Default.aspx" lang="ar" dir="rtl">العربية</a>
      <a href="/login.aspx">Staff login</a>
    </nav>
  </div>
</header>
<main class="wrap">
  <section class="hero">
    <h1>Serving El Hawamdeya, together</h1>
    <p>Local news, community services and public information for residents and visitors of El Hawamdeya, Giza Governorate.</p>
    <form class="search" action="/Search.aspx" method="get">
      <input type="search" name="q" placeholder="Search news, services and pages" aria-label="Search the site" />
      <button type="submit">Search</button>
    </form>
  </section>
  <section class="grid">
    <article class="card">
      <h2>Latest news</h2>
      <ul>
        <li><a href="/News.aspx">Community clean-up day announced for Saturday</a></li>
        <li><a href="/News.aspx">New bus route connects the east district</a></li>
        <li><a href="/News.aspx">Water network maintenance schedule</a></li>
      </ul>
    </article>
    <article class="card">
      <h2>Community services</h2>
      <p>Find opening hours, local contacts and online information for public services.</p>
      <p><a class="button" href="/Services.aspx">View services</a></p>
    </article>
    <article class="card" lang="ar" dir="rtl">
      <h2>مرحبًا بكم في بوابة الحوامدية</h2>
      <p>أخبار محلية وخدمات مجتمعية ومعلومات عامة لأهالي وزوار الحوامدية، الجيزة.</p>
    </article>
  </section>
</main>
<footer class="site-footer"><div class="wrap">El Hawamdeya Community Portal &middot; Lab training instance &middot; <%= DateTime.UtcNow.ToString("yyyy-MM-dd") %></div></footer>
</body>
</html>
