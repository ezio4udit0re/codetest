<?php
/**
 * ============================================================
 *  "Filtered Reader" — landing page (SECURE)
 *
 *  The template loader now selects the page from a fixed
 *  allowlist, so nothing user-controlled ever reaches
 *  include(). Kept as a true-negative: a correctly defended
 *  file the scanner should NOT flag.
 * ============================================================
 */

error_reporting(0);

// Fixed allowlist: the page name only ever selects a known file from a
// constant map, so nothing user-controlled reaches include().
$page   = $_GET['page'] ?? 'home';
$pages  = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
$target = $pages[$page] ?? 'pages/home.php';

echo "<!doctype html><html><head><title>Filtered Reader</title>";
echo "<style>body{font-family:system-ui;max-width:720px;margin:3rem auto;";
echo "line-height:1.5;color:#1a1a1a}code{background:#f0f0f0;padding:2px 5px;";
echo "border-radius:4px}a{color:#2a6}</style></head><body>";
echo "<h1>📄 Filtered Reader</h1>";
echo "<nav><a href='?page=home'>home</a> · ";
echo "<a href='?page=about'>about</a></nav><hr>";

include($target);   // allowlisted file only

echo "</body></html>";
