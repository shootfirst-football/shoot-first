<?php
/* ------------------------------------------------------------------
   Shoot First – order form mailer
   Upload this file to your webspace (it must be reachable over https).
   Then put its address in CONFIG.phpUrl in the order form.
   ------------------------------------------------------------------ */

// ===== SETTINGS =====
$TO_EMAIL      = 'orders@subbuteocollectables.co.uk';                 // where orders are sent
$FROM_EMAIL    = 'noreply@subbuteocollectables.co.uk'; // the mailbox orders are sent from (same as SMTP_USER)
$FROM_NAME     = 'Shoot First Orders';
$SEND_CUSTOMER_COPY = true;                          // email the customer a copy of their order
$ALLOWED_ORIGINS = [                                 // sites allowed to use this script
  'https://subbuteocollectables.co.uk',
  'https://www.subbuteocollectables.co.uk',
  'https://shootfirst-football.github.io',
];
$MAX_PER_HOUR  = 10;                                 // per visitor, to stop spam floods

// Send by logging in to the noreply mailbox at Heart Internet
$SMTP_HOST     = 'mta.extendcp.co.uk';
$SMTP_PORT     = 587;            // 587 = STARTTLS. If it won't connect, try 465 with 'ssl'
$SMTP_SECURE   = 'tls';          // 'tls' for port 587, 'ssl' for port 465
$SMTP_USER     = 'noreply@subbuteocollectables.co.uk';   // full email address of the mailbox (same as FROM_EMAIL)
$SMTP_PASS     = 'MHF^tm7Cj';
$DEBUG         = false;          // set true briefly to see the exact error message
// =====================

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, $ALLOWED_ORIGINS, true)) {
  header('Access-Control-Allow-Origin: ' . $origin);
  header('Vary: Origin');
  header('Access-Control-Allow-Methods: POST, OPTIONS');
  header('Access-Control-Allow-Headers: Content-Type, Accept');
}
header('Content-Type: application/json; charset=utf-8');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') { http_response_code(204); exit; }

function reply($ok, $msg = '', $code = 200) {
  http_response_code($code);
  echo json_encode(['success' => $ok, 'message' => $msg]);
  exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') reply(false, 'POST only', 405);
if (!in_array($origin, $ALLOWED_ORIGINS, true)) reply(false, 'Origin not allowed', 403);

$raw = file_get_contents('php://input');
if (strlen($raw) > 100000) reply(false, 'Too large', 413);
$data = json_decode($raw, true);
if (!is_array($data)) reply(false, 'Bad request', 400);

// honeypot: real people never tick this hidden box
if (!empty($data['botcheck'])) reply(true);

// simple rate limit per IP
$ip = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$rlFile = sys_get_temp_dir() . '/sf_order_' . md5($ip);
$now = time();
$hits = array_filter(@json_decode(@file_get_contents($rlFile), true) ?: [], fn($t) => $t > $now - 3600);
if (count($hits) >= $MAX_PER_HOUR) reply(false, 'Too many orders, please try later', 429);
$hits[] = $now;
@file_put_contents($rlFile, json_encode(array_values($hits)));

// clean inputs (strip line breaks from anything used in headers)
$oneLine = fn($s) => trim(preg_replace('/[\r\n]+/', ' ', (string)$s));
$name    = mb_substr($oneLine($data['name'] ?? ''), 0, 100);
$email   = $oneLine($data['email'] ?? '');
$subject = mb_substr($oneLine($data['subject'] ?? 'New order'), 0, 200);
$message = mb_substr((string)($data['message'] ?? ''), 0, 50000);

if ($name === '' || $message === '') reply(false, 'Missing details', 400);
if (!filter_var($email, FILTER_VALIDATE_EMAIL)) reply(false, 'Invalid email', 400);

function smtp_send($to, $subject, $body, $fromEmail, $fromName, $replyTo) {
  global $SMTP_HOST, $SMTP_PORT, $SMTP_SECURE, $SMTP_USER, $SMTP_PASS;
  $err = '';
  $remote = ($SMTP_SECURE === 'ssl' ? 'ssl://' : 'tcp://') . $SMTP_HOST . ':' . $SMTP_PORT;
  $fp = @stream_socket_client($remote, $eno, $estr, 20);
  if (!$fp) return 'connect failed: ' . $estr;
  stream_set_timeout($fp, 20);
  $read = function () use ($fp) { $out = ''; while (($line = fgets($fp, 1024)) !== false) { $out .= $line; if (strlen($line) < 4 || $line[3] === ' ') break; } return $out; };
  $cmd = function ($c, $want) use ($fp, $read) { if ($c !== null) fwrite($fp, $c . "\r\n"); $r = $read(); if ((int)substr($r, 0, 3) !== $want) throw new Exception(trim(($c && stripos($c, 'AUTH') === false ? $c . ' -> ' : '') . $r)); return $r; };
  try {
    $cmd(null, 220);
    $host = $_SERVER['SERVER_NAME'] ?? 'localhost';
    $cmd("EHLO $host", 250);
    if ($SMTP_SECURE === 'tls') {
      $cmd('STARTTLS', 220);
      if (!stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) throw new Exception('TLS failed');
      $cmd("EHLO $host", 250);
    }
    $cmd('AUTH LOGIN', 334);
    $cmd(base64_encode($SMTP_USER), 334);
    try { $cmd(base64_encode($SMTP_PASS), 235); } catch (Exception $e) { throw new Exception('login failed (check SMTP_USER / SMTP_PASS)'); }
    $cmd("MAIL FROM:<$fromEmail>", 250);
    $cmd("RCPT TO:<$to>", 250);
    $cmd('DATA', 354);
    $domain = substr(strrchr($fromEmail, '@'), 1);
    $headers = [
      'Date: ' . date('r'),
      'Message-ID: <' . bin2hex(random_bytes(12)) . '@' . $domain . '>',
      'From: ' . mb_encode_mimeheader($fromName, 'UTF-8') . " <$fromEmail>",
      "To: <$to>",
      "Reply-To: <$replyTo>",
      'Subject: ' . mb_encode_mimeheader($subject, 'UTF-8'),
      'MIME-Version: 1.0',
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
    ];
    $msg = implode("\r\n", $headers) . "\r\n\r\n" . rtrim(chunk_split(base64_encode($body), 76, "\r\n")) . "\r\n.";
    $cmd($msg, 250);
    $cmd('QUIT', 221);
  } catch (Exception $e) { $err = $e->getMessage(); }
  fclose($fp);
  return $err; // '' means sent
}

$err = smtp_send($TO_EMAIL, $subject, $message, $FROM_EMAIL, $FROM_NAME, $email);
if ($err !== '') { error_log('Order mail failed: ' . $err); reply(false, $DEBUG ? $err : 'Mail server error', 500); }

if ($SEND_CUSTOMER_COPY) {
  $intro = "Hi $name,\n\nThanks for your order request. Here's a copy of what you sent. "
         . "I'll be in touch soon to confirm the price. There's nothing to pay until you've seen photos of the finished painting.\n\n"
         . "Shoot First\n\n------------------------------\n\n";
  smtp_send($email, 'Your Shoot First order request', $intro . $message, $FROM_EMAIL, $FROM_NAME, $TO_EMAIL);
}

reply(true);
