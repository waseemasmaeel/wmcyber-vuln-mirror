<?php
/**
 * يبني مرآة الثغرات من تغذية Wordfence Intelligence (JSON) إلى SQLite مضغوط + manifest موقَّع.
 * يعمل داخل GitHub Action (أو محليًا). لا يتصل بالشبكة: يقرأ ملف التغذية المُنزَّل مسبقًا.
 *
 *   MIRROR_SIGN_KEY=<base64 64 byte> php build-mirror.php --feed=feed.json --out=dist --seq=<رقم>
 *
 * يتطلب إضافات PHP: sodium, sqlite3, zlib, mbstring (يتحقق السكربت منها عند البدء).
 *
 * المخرجات في --out:
 *   vulns.sqlite.gz         قاعدة SQLite (مضغوطة gzip)
 *   manifest.json           {format,schema,seq,generated_at,source,rows,sha256_gz,sha256_db,size_gz,size_db}
 *   manifest.json.sig       توقيع Ed25519 منفصل (base64) على الرسالة: "WMVM1\n" + بايتات manifest.json بالضبط
 *                           (البادئة WMVM1 تفصل نطاق التوقيع؛ على المُتحقِّق إضافتها قبل التحقق)
 *
 * الإسناد المطلوب بشروط Wordfence Intelligence: رابط السجل لكل ثغرة، وحقوق Defiant، وإسناد MITRE عند عرض ثغرات MITRE.
 * يُحفظ كله في قاعدة البيانات (جدول meta: notice_defiant و notice_mitre، وأعمدة url و mitre في جدول vulns)
 * لتعرضه الإضافة للمستخدم النهائي. الإسناد غير موجود في manifest.json.
 */
declare(strict_types=1);

const WMVM_SCHEMA = 1;
const WMVM_RECORD_URL = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';
/** بادئة فصل نطاق التوقيع: الرسالة الموقَّعة = WMVM_SIG_PREFIX . بايتات manifest.json */
const WMVM_SIG_PREFIX = "WMVM1\n";

/** @return array{db:string,rows:int} */
function wmvm_build_sqlite(array $feed, string $path, int $seq, string $generated_at): array
{
    @unlink($path);
    $db = new SQLite3($path);
    $db->exec('PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;');
    $db->exec('CREATE TABLE meta (k TEXT PRIMARY KEY, v TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE vulns (id TEXT PRIMARY KEY, title TEXT NOT NULL, cve TEXT NOT NULL DEFAULT "", cvss REAL, rating TEXT NOT NULL DEFAULT "",
            url TEXT NOT NULL, mitre INTEGER NOT NULL DEFAULT 0, published TEXT NOT NULL DEFAULT "", updated TEXT NOT NULL DEFAULT "") WITHOUT ROWID;
        CREATE TABLE affected (vuln_id TEXT NOT NULL, slug TEXT NOT NULL, from_v TEXT NOT NULL, from_incl INTEGER NOT NULL,
            to_v TEXT NOT NULL, to_incl INTEGER NOT NULL, patched TEXT NOT NULL DEFAULT "");
        CREATE INDEX affected_slug ON affected(slug);');
    $db->exec('BEGIN');
    $iv = $db->prepare('INSERT OR REPLACE INTO vulns (id,title,cve,cvss,rating,url,mitre,published,updated) VALUES (?,?,?,?,?,?,?,?,?)');
    $ia = $db->prepare('INSERT INTO affected (vuln_id,slug,from_v,from_incl,to_v,to_incl,patched) VALUES (?,?,?,?,?,?,?)');
    $rows = 0;
    $notice_defiant = '';
    $notice_mitre = '';
    foreach ($feed as $key => $e) {
        if (!is_array($e)) {
            continue;
        }
        $plugins = array_filter((array) ($e['software'] ?? []), fn($s) => is_array($s) && ($s['type'] ?? '') === 'plugin' && !empty($s['slug']));
        if (!$plugins) {
            continue;
        }
        $id = (string) ($e['id'] ?? $key);
        $copy = $e['copyrights'] ?? [];
        $mitre = stripos((string) json_encode($copy), 'mitre') !== false ? 1 : 0;
        if ($notice_defiant === '' && isset($copy['defiant']['notice'])) {
            $notice_defiant = (string) $copy['defiant']['notice'];
        }
        if ($notice_mitre === '' && isset($copy['mitre']['notice'])) {
            $notice_mitre = (string) $copy['mitre']['notice'];
        }
        $cvss = isset($e['cvss']['score']) && is_numeric($e['cvss']['score']) ? (float) $e['cvss']['score'] : null;
        $iv->bindValue(1, $id);
        $iv->bindValue(2, mb_substr((string) ($e['title'] ?? ''), 0, 300, 'UTF-8'));
        $iv->bindValue(3, (string) ($e['cve'] ?? ''));
        $iv->bindValue(4, $cvss, $cvss === null ? SQLITE3_NULL : SQLITE3_FLOAT);
        $iv->bindValue(5, (string) ($e['cvss']['rating'] ?? ''));
        $iv->bindValue(6, WMVM_RECORD_URL . rawurlencode($id));
        $iv->bindValue(7, $mitre, SQLITE3_INTEGER);
        $iv->bindValue(8, (string) ($e['published'] ?? ''));
        $iv->bindValue(9, (string) ($e['updated'] ?? ''));
        $iv->execute();
        $iv->reset();
        foreach ($plugins as $sw) {
            $patched = (string) (array_values(array_filter((array) ($sw['patched_versions'] ?? []), 'is_string'))[0] ?? '');
            foreach ((array) ($sw['affected_versions'] ?? []) as $r) {
                if (!is_array($r)) {
                    continue;
                }
                $ia->bindValue(1, $id);
                $ia->bindValue(2, strtolower((string) $sw['slug']));
                $ia->bindValue(3, (string) ($r['from_version'] ?? '*'));
                $ia->bindValue(4, !empty($r['from_inclusive']) ? 1 : 0, SQLITE3_INTEGER);
                $ia->bindValue(5, (string) ($r['to_version'] ?? '*'));
                $ia->bindValue(6, !empty($r['to_inclusive']) ? 1 : 0, SQLITE3_INTEGER);
                $ia->bindValue(7, $patched);
                $ia->execute();
                $ia->reset();
                $rows++;
            }
        }
    }
    $meta = ['schema' => (string) WMVM_SCHEMA, 'seq' => (string) $seq, 'generated_at' => $generated_at, 'source' => 'wordfence-intelligence',
        'notice_defiant' => $notice_defiant !== '' ? $notice_defiant : 'Wordfence Intelligence Vulnerability Data Feed, © Defiant Inc. Used under the Wordfence Intelligence terms: https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/',
        'notice_mitre' => $notice_mitre !== '' ? $notice_mitre : 'Includes information from MITRE CVE® records: © MITRE Corporation, used under the CVE Terms of Use (https://www.cve.org/Legal/TermsOfUse).'];
    $im = $db->prepare('INSERT INTO meta (k,v) VALUES (?,?)');
    foreach ($meta as $k => $v) {
        $im->bindValue(1, $k);
        $im->bindValue(2, $v);
        $im->execute();
        $im->reset();
    }
    $db->exec('COMMIT');
    $db->exec('VACUUM');
    $db->close();
    return ['db' => $path, 'rows' => $rows];
}

/** يبني manifest + توقيع. $secret_b64 = المفتاح السري 64 بايت base64. */
function wmvm_build(array $feed, string $outdir, int $seq, string $secret_b64, ?string $now = null): array
{
    // نتحقق من المفتاح أولًا: لا نبني شيئًا ولا نترك ملفات جزئية إن كان معطوبًا
    $sk = base64_decode($secret_b64, true);
    if ($sk === false || strlen($sk) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES) {
        throw new RuntimeException('bad MIRROR_SIGN_KEY');
    }
    if (!is_dir($outdir) && !mkdir($outdir, 0755, true)) {
        throw new RuntimeException('cannot create out dir');
    }
    $now = $now ?? gmdate('Y-m-d\TH:i:s\Z');
    $dbfile = $outdir . '/vulns.sqlite';
    $b = wmvm_build_sqlite($feed, $dbfile, $seq, $now);
    $raw = (string) file_get_contents($dbfile);
    $gz = gzencode($raw, 9);
    file_put_contents($outdir . '/vulns.sqlite.gz', $gz);
    @unlink($dbfile);
    $manifest = [
        'format' => 1, 'schema' => WMVM_SCHEMA, 'seq' => $seq, 'generated_at' => $now, 'source' => 'wordfence-intelligence',
        'rows' => $b['rows'], 'sha256_gz' => hash('sha256', $gz), 'sha256_db' => hash('sha256', $raw), 'size_gz' => strlen($gz), 'size_db' => strlen($raw),
    ];
    $json = json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) . "\n";
    file_put_contents($outdir . '/manifest.json', $json);
    file_put_contents($outdir . '/manifest.json.sig', base64_encode(sodium_crypto_sign_detached(WMVM_SIG_PREFIX . $json, $sk)) . "\n");
    return $manifest;
}

if (PHP_SAPI === 'cli' && realpath($_SERVER['SCRIPT_FILENAME'] ?? '') === __FILE__) {
    foreach (['sodium', 'sqlite3', 'zlib', 'mbstring'] as $ext) {
        if (!extension_loaded($ext)) {
            fwrite(STDERR, "إضافة PHP المطلوبة غير مفعّلة: $ext\n");
            exit(2);
        }
    }
    $o = getopt('', ['feed:', 'out:', 'seq:']);
    $key = getenv('MIRROR_SIGN_KEY') ?: '';
    if (empty($o['feed']) || empty($o['out']) || !isset($o['seq']) || $key === '') {
        fwrite(STDERR, "usage: MIRROR_SIGN_KEY=... php build-mirror.php --feed=feed.json --out=dist --seq=N\n");
        exit(2);
    }
    if ((int) $o['seq'] < 1) {
        fwrite(STDERR, "--seq يجب أن يكون رقمًا صحيحًا موجبًا\n");
        exit(2);
    }
    $feed = json_decode((string) file_get_contents($o['feed']), true);
    if (!is_array($feed) || count($feed) < 100) {
        fwrite(STDERR, "feed غير صالح أو صغير بشكل مريب: لن يُنشر (حماية من رفع مرآة فارغة)\n");
        exit(3);
    }
    try {
        $m = wmvm_build($feed, $o['out'], (int) $o['seq'], $key);
    } catch (Throwable $e) {
        fwrite(STDERR, 'build failed: ' . $e->getMessage() . "\n");
        exit(1);
    }
    echo json_encode($m), "\n";
}

