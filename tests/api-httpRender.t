use Test::More tests => 22;

use Cwd;
use URI::Escape;
use ArkimeTest;
use JSON;
use strict;

my $pwd = "*/pcap";

# html response
    my $sdId = viewerGet("/sessions.json?date=-1&expression=" . uri_escape("file=$pwd/http-simple-get.pcap && protocols==http"));
    my $id = $sdId->{data}->[0]->{id};
    my $encodedId = uri_escape($id);

    my $sd = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$id/packets?line=false&ts=false&base=natural")->content;
    ok($sd =~ m{class="http-render".*href="api/session/test/\Q$encodedId\E/render/1"}s, "packets have render button");
    ok($sd =~ m{rel="noopener noreferrer"}, "render button opens without opener");

    my $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$encodedId/render/1");
    is($res->code, 200, "render status");
    my $csp = $res->header('Content-Security-Policy');
    ok($csp =~ /^sandbox;/, "render csp sandbox");
    ok($csp =~ /script-src 'none'/, "render csp no scripts");
    ok($csp =~ /default-src 'none'/, "render csp no network");
    is($res->header('X-Content-Type-Options'), "nosniff", "render nosniff");
    ok($res->content =~ m{<meta http-equiv="Content-Security-Policy" content="default-src 'none'}, "render meta csp");
    ok($res->content !~ m{<script}i, "render has no script");
    ok($res->content =~ m{Arkime render}, "render info box");

# through another viewer, headers must survive the proxy
    $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8125/api/session/test/$encodedId/render/1");
    is($res->code, 200, "multi render status");
    ok($res->header('Content-Security-Policy') =~ /^sandbox;.*script-src 'none'/, "multi render csp");
    ok($res->content !~ m{<script}i, "multi render has no script");

# bad requests
    $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$encodedId/render/99");
    is($res->code, 404, "render missing response");
    ok($res->header('Content-Security-Policy') =~ /^sandbox;/, "render missing response csp");

    $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$encodedId/render/abc");
    is($res->code, 400, "render bad response number");

# gzip xml response is shown as text
    $sdId = viewerGet("/sessions.json?date=-1&expression=" . uri_escape("file=$pwd/http-content-gzip.pcap && protocols==http"));
    $id = uri_escape($sdId->{data}->[0]->{id});
    $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$id/render/1");
    is($res->code, 200, "render gzip status");
    ok($res->content =~ m{<pre[^>]*>&#60;\?xml version=&#34;1.0&#34;\?&#62;}, "render gzip xml as text");

# 304 responses don't get a button
    $sdId = viewerGet("/sessions.json?date=-1&expression=" . uri_escape("file=$pwd/80211http.pcap && protocols==http"));
    $id = $sdId->{data}->[0]->{id};
    $encodedId = uri_escape($id);
    $sd = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$id/packets?line=false&ts=false&base=natural")->content;
    ok($sd =~ m{/render/1"}, "80211 render button 1");
    ok($sd !~ m{/render/2"}, "80211 no render button for 304");

# resources api used between viewers
    $res = $ArkimeTest::userAgent->get("http://$ArkimeTest::host:8123/api/session/test/$encodedId/httpresources");
    is($res->code, 200, "httpresources status");
    my $json = from_json($res->content);
    ok(ref($json->{resources}) eq "ARRAY", "httpresources list");
