#!/usr/bin/perl
# T-122 independent checksum validation (Perl, different language/chunking).
# Reads originals read-only, sums LE u32 words over [0, u32@0x10), tail zero-padded.
use strict; use warnings; use Digest::SHA qw(sha256_hex);
my %PIN = (
 '1.01' => { T=>0x9ABCE8A, size=>0x9ABCE8A, stored=>0x17A50ADE, sha=>'a0276f25a4542e785a4fd5319b42fe6808b0209e4bdcde5d119f5b90b2e0777d' },
 '1.20' => { T=>0x9C2428A, size=>0x9C2478A, stored=>0xBD97FB5C, sha=>'a130ceae2c8cc4f8ac0734ab5761076d45a5aa0bf4be3406ebb49ac3aefaf2c9' },
 '1.30' => { T=>0x9C0C96A, size=>0x9C0CE6A, stored=>0x7D95B06C, sha=>'72d20d9c1c5a2a18d7e5c1ace7916460cebbfe082b4c46551ffd574ec029040b' },
 '2.00' => { T=>0x9E1D16A, size=>0x9E1D66A, stored=>0x03B263C0, sha=>'3c1c662957003e5bab4f2a8fcb184180d72a92dbdec4fbeea030dac0df755d68' },
);
my $fail=0;
sub check { my($id,$ok,$d)=@_; print(($ok?"PASS ":"FAIL ")."$id :: ".($d//"")."\n"); $fail=1 if !$ok; }
for my $v (sort keys %PIN) {
  my $p=$PIN{$v}; my $path="firmware/original/$v/FPUPDATE.DAT";
  open(my $fh,'<:raw',$path) or die $path;
  local $/; my $h=sha256_hex(<$fh>); close $fh;
  check("T122-121-PL.$v.sha", $h eq $p->{sha}, substr($h,0,16));
  open($fh,'<:raw',$path) or die $path;
  my $total=0; my $left=$p->{T}; my $CH=65536; # 64KiB chunks, x4-aligned
  while($left>0){
    my $n=$left>$CH?$CH:$left; read($fh,my $buf,$n)==$n or die "short";
    for my $w (unpack('V*', substr($buf,0,$n-($n%4)))) { $total=($total+$w)&0xFFFFFFFF; }
    $left-=$n;
  }
  seek($fh, ($p->{T}/4|0)*4, 0); read($fh,my $tail,$p->{T}%4);
  if($p->{T}%4){ my $pad=$tail.("\x00"x(4-($p->{T}%4))); $total=($total+unpack('V',$pad))&0xFFFFFFFF; }
  close $fh;
  check("T122-121-PL.$v.zero", $total==0, sprintf('0x%08X',$total));
  # stored word
  open($fh,'<:raw',$path) or die $path; seek($fh,0x1FC,0); read($fh,my $sb,4); close $fh;
  check("T122-121-PL.$v.stored", unpack('V',$sb)==$p->{stored}, sprintf('0x%08X',unpack('V',$sb)));
}
print($fail?"FAIL\n":"ALL PASS\n"); exit($fail?1:0);
