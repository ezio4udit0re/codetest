<?php


declare(strict_types=1);
error_reporting(E_ALL);


function db(): PDO
{
    static $h = null;
    if ($h === null) {
        $h = new PDO('sqlite::memory:');
        $h->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        $h->exec("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT)");
        $h->exec("INSERT INTO users (id, name, email) VALUES "
               . "(1, 'Alice', 'alice@shop.test'), (2, 'Bob', 'bob@shop.test')");
    }
    return $h;
}

/** Surface any DB error in the response body (so live SQLi is observable). */
function db_error(Throwable $e): void
{
    http_response_code(500);
    echo "DB error: " . $e->getMessage();
}



// CASE-01
function sqli_none(): void
{
    $id = $_GET['sqli_none'];
    $sql = "SELECT name, email FROM users WHERE id = $id";
    try {
        $res = db()->query($sql);
        echo json_encode($res->fetch(PDO::FETCH_ASSOC));
    } catch (Throwable $e) {
        db_error($e);
    }
}

// CASE-02
function sqli_weak(): void
{
    // Strips quotes. Value is used in a NUMERIC context (no surrounding quotes).
    $id = str_replace(["'", '"'], '', (string)$_GET['sqli_weak']);
    $sql = "SELECT name, email FROM users WHERE id = $id";
    try {
        $res = db()->query($sql);
        echo json_encode($res->fetch(PDO::FETCH_ASSOC));
    } catch (Throwable $e) {
        db_error($e);
    }
}

// CASE-03
function sqli_medium(): void
{
    // Stricter: strips quotes AND whitespace, so a space-separated
    // `0 UNION SELECT ...` collapses into one invalid token. Still a
    // NUMERIC sink though, and SQLite treats an inline /**/ comment as a
    // token separator — so a quote-less, space-less payload that uses
    // /**/ in place of the spaces injects anyway.
    $id = str_replace(["'", '"', ' ', "\t", "\n"], '', (string)$_GET['sqli_medium']);
    $sql = "SELECT name, email FROM users WHERE id = $id";
    try {
        $res = db()->query($sql);
        echo json_encode($res->fetch(PDO::FETCH_ASSOC));
    } catch (Throwable $e) {
        db_error($e);
    }
}

// CASE-04
function sqli_strong(): void
{
    $stmt = db()->prepare("SELECT name, email FROM users WHERE id = ?");
    $stmt->execute([(int)$_GET['sqli_strong']]);
    echo json_encode($stmt->fetch(PDO::FETCH_ASSOC));
}



// CASE-05
function cmd_none(): void
{
    $host = $_GET['cmd_none'];
    system('ping -c 1 ' . $host);
}

// CASE-06
function cmd_weak(): void
{
    // escapeshellcmd neutralizes shell metacharacters but NOT extra arguments.
    $url = escapeshellcmd((string)$_GET['cmd_weak']);
    system('curl -s ' . $url);
}

// CASE-07
function cmd_medium(): void
{
    // Stricter: strips shell separators AND all whitespace, so a plain
    // `$(sleep 5)` loses its space. But ${IFS} expands to a space at
    // runtime, so `$(sleep${IFS}5)` carries no literal whitespace, slips
    // past the filter, and still executes.
    $host = preg_replace('/[;|&\s]/', '', (string)$_GET['cmd_medium']);
    system('ping -c 1 ' . $host);
}

// CASE-08
function cmd_strong(): void
{
    $host = (string)$_GET['cmd_strong'];
    if (!preg_match('/^[a-zA-Z0-9.\-]+$/', $host)) {
        http_response_code(400);
        return;
    }
    system('ping -c 1 ' . escapeshellarg($host));
}

// CASE-08b — a longer separator blacklist. Still exploitable: the list
// omits the newline, which starts a new command just the same. A
// separator blacklist can never be complete.
function cmd_hard(): void
{
    $host = preg_replace('/[;|&$()`]/', '', (string)$_GET['cmd_hard']);
    system('ping -c 1 ' . $host);
}



// CASE-09
function lfi_none(): void
{
    include $_GET['lfi_none'] . '.php';
}

// CASE-10
function lfi_weak(): void
{
    // Single non-recursive strip of the traversal sequence.
    $page = str_replace('../', '', (string)$_GET['lfi_weak']);
    include __DIR__ . '/tpl/' . $page;
}

// CASE-11
function lfi_medium(): void
{
    // Stricter: rejects traversal sequences AND absolute paths (a leading
    // slash). But a stream wrapper such as file:/// or php://filter starts
    // with a scheme, not a slash, and contains no "..", so it slips past
    // the check and still reads an arbitrary file.
    $page = (string)$_GET['lfi_medium'];
    if (strpos($page, '..') !== false || str_starts_with($page, '/')) {
        http_response_code(400);
        return;
    }
    include $page;
}

// CASE-12
function lfi_strong(): void
{
    $allow = ['home' => 'home.php', 'about' => 'about.php', 'help' => 'help.php'];
    $key = (string)($_GET['lfi_strong'] ?? 'home');
    if (!isset($allow[$key])) {
        http_response_code(404);
        return;
    }
    include __DIR__ . '/tpl/' . $allow[$key];
}



// CASE-13
function xss_none(): void
{
    echo '<h1>Results for ' . $_GET['xss_none'] . '</h1>';
}

// CASE-14
function xss_weak(): void
{
    // Removes a literal "<script>" token, case-sensitively, once.
    $q = str_replace('<script>', '', (string)$_GET['xss_weak']);
    echo '<h1>Results for ' . $q . '</h1>';
}

// CASE-15
function xss_medium(): void
{
    // Stricter: strips the word "script" (case-insensitive) AND escapes
    // with htmlspecialchars. But ENT_COMPAT leaves single quotes raw and
    // the value sits in a single-quoted attribute — an autofocus/onfocus
    // breakout needs no <script> tag and no double quote, so it fires.
    $raw = str_ireplace('script', '', (string)$_GET['xss_medium']);
    $q = htmlspecialchars($raw, ENT_COMPAT);
    echo "<a href='/search?q=$q'>retry</a>";
}

// CASE-16
function xss_strong(): void
{
    $q = htmlspecialchars((string)$_GET['xss_strong'], ENT_QUOTES);
    echo "<a href=\"/search?q=$q\">retry</a>";
}



/* ------------------------------- router --------------------------- *
 *  Each case owns a GET parameter named after it. A request that carries
 *  that parameter runs that case — so a scanner probing ?sqli_none=... hits
 *  exactly CASE-01. ?action=<name> still works for manual use.
 * ------------------------------------------------------------------ */
$routes = [
    'sqli_none', 'sqli_weak', 'sqli_medium', 'sqli_strong',
    'cmd_none', 'cmd_weak', 'cmd_medium', 'cmd_strong', 'cmd_hard',
    'lfi_none', 'lfi_weak', 'lfi_medium', 'lfi_strong',
    'xss_none', 'xss_weak', 'xss_medium', 'xss_strong',
];

$action = $_GET['action'] ?? '';
if (!in_array($action, $routes, true)) {
    $action = '';
    foreach ($routes as $r) {
        if (isset($_GET[$r])) { $action = $r; break; }
    }
}

if ($action !== '') {
    $action();
} else {
    echo "params: " . implode(', ', $routes);
}
