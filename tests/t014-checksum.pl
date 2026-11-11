#!/usr/bin/perl
# T-014 independent checksum verifier (validator-owned; Perl 5, Digest::SHA only).
#
# E5: is header field 0x1FC an additive LE-u32 correction word over [0, field@0x10),
#     with the stored word inside the summed range, the final partial word
#     zero-padded, the 0x500 trailer excluded, and total == 0 mod 2^32?
#
# Deliberately a different language / code path from T-013's Python
# (unpack "V*" per word, explicit % 2**32 accumulation, no struct.iter_unpack).
# In-memory negative controls only; the file is opened ":raw" read-only and
# never written. Also re-computes the four range SHA-256s with Digest::SHA as a
# third implementation path (after Python hashlib and shasum).
#
# usage: perl tests/t014-checksum.pl
# exit 0 = all expected results reproduced, 1 = mismatch, 2 = STOP on input hash
use strict;
use warnings;
use Digest::SHA qw(sha256_hex);
use Fcntl qw(SEEK_SET);

my @FILES = (
  ['1.01', 'firmware/original/1.01/FPUPDATE.DAT', 162254474,
   'a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d'],
  ['1.20', 'firmware/original/1.20/FPUPDATE.DAT', 163727242,
   'a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9'],
  ['1.30', 'firmware/original/1.30/FPUPDATE.DAT', 163630698,
   '72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b'],
  ['2.00', 'firmware/original/2.00/FPUPDATE.DAT', 165795434,
   '3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68'],
);
my $CHUNK = 4 << 20;
my $M = 4294967296;
my $fails = 0;

sub slurp_range {
  my ($path, $off, $len) = @_;
  open(my $fh, '<:raw', $path) or die "open $path: $!";
  seek($fh, $off, SEEK_SET) or die "seek $path: $!";
  my $buf = '';
  my $left = $len;
  while ($left > 0) {
    my $want = $left < 1048576 ? $left : 1048576;
    my $n = read($fh, my $b, $want);
    die "short read $path at $off" unless defined $n && $n > 0;
    $buf .= $b;
    $left -= $n;
  }
  close $fh;
  return $buf;
}

sub sha_of_range { return sha256_hex(slurp_range(@_)); }
sub u32 { return unpack('V', slurp_range($_[0], $_[1], 4)); }

# LE u32 sum over [0,$extent); returns (total, words, tailbytes)
sub le_sum {
  my ($path, $extent) = @_;
  open(my $fh, '<:raw', $path) or die "open $path: $!";
  my $total = 0;
  my $words = 0;
  my $left = $extent;
  while ($left >= 4) {
    my $want = $left < $CHUNK ? $left : $CHUNK;
    $want -= $want % 4;
    my $n = read($fh, my $b, $want);
    die "short read $path" unless defined $n && $n == $want;
    my @w = unpack('V*', $b);
    $total = ($total + $_) % $M for @w;
    $words += scalar @w;
    $left -= $n;
  }
  my $tn = $left;
  if ($tn > 0) {
    my $n = read($fh, my $b, $tn);
    die "short tail $path" unless defined $n && $n == $tn;
    $total = ($total + unpack('V', $b . ("\0" x (4 - $tn)))) % $M;
  }
  close $fh;
  return ($total, $words, $tn);
}

# LE u32 sum over [0,$extent) with one word patched in the read buffer.
# In-memory negative control: nothing is written to disk.
sub le_sum_patched {
  my ($path, $extent, $off, $newword) = @_;
  open(my $fh, '<:raw', $path) or die "open $path: $!";
  my $total = 0;
  my $pos = 0;
  my $left = $extent;
  while ($left >= 4) {
    my $want = $left < $CHUNK ? $left : $CHUNK;
    $want -= $want % 4;
    my $n = read($fh, my $b, $want);
    die "short read $path" unless defined $n && $n == $want;
    if ($off >= $pos && $off < $pos + $n) {
      substr($b, $off - $pos, 4, pack('V', $newword));
    }
    my @w = unpack('V*', $b);
    $total = ($total + $_) % $M for @w;
    $pos += $n;
    $left -= $n;
  }
  if ($left > 0) {
    my $n = read($fh, my $b, $left);
    die "short tail $path" unless defined $n && $n == $left;
    $total = ($total + unpack('V', $b . ("\0" x (4 - $left)))) % $M;
  }
  close $fh;
  return $total;
}

# big-endian word sum over the same extent (negative control)
sub be_sum {
  my ($path, $extent) = @_;
  open(my $fh, '<:raw', $path) or die "open $path: $!";
  my $total = 0;
  my $left = $extent;
  while ($left >= 4) {
    my $want = $left < $CHUNK ? $left : $CHUNK;
    $want -= $want % 4;
    my $n = read($fh, my $b, $want);
    die "short read $path" unless defined $n && $n == $want;
    my @w = unpack('N*', $b);
    $total = ($total + $_) % $M for @w;
    $left -= $n;
  }
  if ($left > 0) {
    my $n = read($fh, my $b, $left);
    die "short tail" unless defined $n && $n == $left;
    # left-align the partial word as a big-endian word
    my $v = 0;
    $v = ($v << 8) | $_ for (unpack('C*', $b), (0) x (4 - $left));
    $total = ($total + $v) % $M;
  }
  close $fh;
  return $total;
}

print "# T-014 checksum verifier (Perl $^V, Digest::SHA)\n";
print "# read-only; originals opened '<:raw'; nothing written\n\n";

my %P;
for my $rec (@FILES) {
  my ($v, $p, $size, $sha) = @$rec;
  my $got_size = -s $p;
  if (!defined $got_size || $got_size != $size) {
    print "STOP: $p size $got_size != $size\n";
    exit 2;
  }
  my $got = sha_of_range($p, 0, $size);
  if ($got ne $sha) { print "STOP: $p sha256 $got != $sha\n"; exit 2; }
  $P{$v} = $p;
  printf "  %s: size+SHA-256 OK (%s)\n", $v, $p;
}

print "\n## E1/E3 third-path range SHA-256 (Digest::SHA, independent of hashlib)\n";
my @R = (
  ['A updater  [0x200,0xA2C00)', 0x200, 0xA2C00,
   '4bdcdb060c89dcaa18b77d9d7b5f1a4e337627137f0b7c8d9a79a9dcf4048976'],
  ['B main-app [0x8FE3D20,0x9E1C120)', 0x8FE3D20, 0x9E1C120,
   '80350bd2bc37b4ce985742ff85a747f7c7ad1ed9be401534ba57ac3262f1d923'],
  ['zImage     [0x82C3D20,0x84C0D90)', 0x82C3D20, 0x84C0D90,
   '877dc1b0307234037744dfec36dfcef40d4b4780f8c51909420c2173c5cd5118'],
  ['SquashFS   [0x86C3D20,0x8FD2820)', 0x86C3D20, 0x8FD2820,
   '8c8602a0a908c6fb123f00417f5f4cd8d4ee983a61c6d8178ec3590b8f84b113'],
);
for my $r (@R) {
  my ($k, $s, $e, $want) = @$r;
  my $got = sha_of_range($P{'2.00'}, $s, $e - $s);
  my $ok = $got eq $want;
  $fails++ unless $ok;
  printf "  [%s] %-34s %s  (len %d)\n",
         ($ok ? 'PASS' : 'FAIL'), $k, $got, $e - $s;
}

print "\n## E5 additive LE-u32 checksum at 0x1FC\n";
print "  extent = u32 at 0x10; stored = u32 at 0x1FC; total = sum(LE u32 over [0,extent)),\n";
print "  final partial word zero-padded\n\n";
printf "  %-5s %14s %14s %7s %14s %14s %s\n",
       'ver', 'extent', 'file size', 'ext%4', 'stored@0x1FC', 'total', 'expect 0';

my %EXT;
for my $v (qw(1.01 1.20 1.30 2.00)) {
  my $p = $P{$v};
  my $extent = u32($p, 0x10);
  my $stored = u32($p, 0x1FC);
  my ($total, $words, $tn) = le_sum($p, $extent);
  $EXT{$v} = $extent;
  my $size = -s $p;
  my $ok = ($total == 0);
  $fails++ unless $ok;
  printf "  %-5s %14d %14d %7d 0x%010X   0x%010X  %s\n",
         $v, $extent, $size, $extent % 4, $stored, $total, ($ok ? 'PASS' : 'FAIL');
}

print "\n  declared extent vs file size (trailer structure):\n";
for my $v (qw(1.01 1.20 1.30 2.00)) {
  my $size = -s $P{$v};
  my $gap = $size - $EXT{$v};
  my $ok = ($gap == 0 || $gap == 0x500);
  $fails++ unless $ok;
  printf "    %-5s extent %d, size %d, size-extent = 0x%X  [%s]\n",
         $v, $EXT{$v}, $size, $gap,
         ($gap == 0 ? 'no trailer (1.01)' : $gap == 0x500 ? '0x500 trailer' : 'UNEXPECTED');
}


my $p = $P{'2.00'};
my $extent = u32($p, 0x10);
my $stored = u32($p, 0x1FC);
my ($base_total) = le_sum($p, $extent);

# (a) genuine in-memory negative control: re-sum the whole extent with ONE word
#     patched in the read buffer (never written). Total must become exactly the
#     word delta, i.e. non-zero.
my $flip_off = 0x2345678;                     # word-aligned, well inside the extent
my $orig_word = u32($p, $flip_off);
my $orig_byte = unpack('C', slurp_range($p, $flip_off, 1));
my $new_byte = $orig_byte ^ 0xFF;
my $new_word = ($orig_word & 0xFFFFFF00) | $new_byte;
my $delta = ($new_word - $orig_word + $M) % $M;
my $flip_total = le_sum_patched($p, $extent, $flip_off, $new_word);
my $ok_flip = ($flip_total != 0 && $flip_total == $delta);
$fails++ unless $ok_flip;
printf "\n  negative control (a) in-memory word patch at 0x%X: byte 0x%02X -> 0x%02X, "
     . "word 0x%08X -> 0x%08X, delta 0x%08X, re-summed total 0x%08X  [%s]\n",
     $flip_off, $orig_byte, $new_byte, $orig_word, $new_word, $delta, $flip_total,
     ($ok_flip ? 'PASS (non-zero, equals delta)' : 'FAIL');
my $after_byte = unpack('C', slurp_range($p, $flip_off, 1));
my $ok_disk = ($after_byte == $orig_byte);
$fails++ unless $ok_disk;
printf "  control (a) disk byte after test: 0x%02X (unchanged: %s)\n",
       $after_byte, ($ok_disk ? 'yes' : 'NO');

# (b) big-endian words over the same extent must NOT total 0
my $be = be_sum($p, $extent);
my $ok_be = ($be != 0);
$fails++ unless $ok_be;
printf "  negative control (b) BE u32 words, same extent: 0x%08X  [%s]\n",
       $be, ($ok_be ? 'PASS (non-zero)' : 'FAIL');

# (c) whole file incl. 0x500 trailer must NOT total 0
my $size = -s $p;
my ($incl) = le_sum($p, $size);
my $ok_incl = ($incl != 0);
$fails++ unless $ok_incl;
printf "  negative control (c) whole file incl. 0x500 trailer: 0x%08X  [%s]\n",
       $incl, ($ok_incl ? 'PASS (non-zero)' : 'FAIL');

# (d) dropping the final partial word must NOT total 0
my ($drop) = le_sum($p, $extent - ($extent % 4));
my $ok_drop = ($drop != 0);
$fails++ unless $ok_drop;
printf "  negative control (d) final partial word dropped: 0x%08X  [%s]\n",
       $drop, ($ok_drop ? 'PASS (non-zero)' : 'FAIL');

# consistency: total == 0  <=>  stored == -sum(others) mod 2^32
my $others = $base_total;                     # base_total already includes stored
my $sum_rest = ($others - $stored) % $M;
my $neg = ($M - $sum_rest) % $M;
my $ok_rel = ($base_total == 0 && $neg == $stored);
$fails++ unless $ok_rel;
printf "\n  relation check: -sum(others) == stored -> 0x%08X vs 0x%08X  [%s]\n",
       $neg, $stored, ($ok_rel ? 'PASS' : 'FAIL');
my $ok_stored = ($stored == 0x03B263C0);
$fails++ unless $ok_stored;
printf "  2.00 stored word equals claimed 0x03B263C0: %s (observed 0x%08X)\n",
       ($ok_stored ? 'PASS' : 'FAIL'), $stored;

printf "\n## summary: %s\n", ($fails ? "$fails FAIL(s)" : 'all checks PASS');
exit($fails ? 1 : 0);
