#!/usr/bin/perl
# Test-only Git reader, fixed argv, run under member UID.
use strict;
use warnings;
my ($repo,$commit)=@ARGV;
die "args" unless @ARGV==2 && $commit =~ /\A[0-9a-f]{40}\z/;
$ENV{GIT_CONFIG_NOSYSTEM}=1;
$ENV{GIT_CONFIG_GLOBAL}='/dev/null';
$ENV{GIT_NO_REPLACE_OBJECTS}=1;
delete @ENV{qw(GIT_DIR GIT_WORK_TREE GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_OBJECT_DIRECTORY)};
my @git=('/usr/local/bin/git',"--git-dir=$repo",
    '-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false');
sub gitread {
    open my $f,'-|',@git,@_ or die "git open";
    binmode $f;
    return $f;
}
my $type=gitread('cat-file','-t',$commit);
die "not commit" unless <$type> eq "commit\n" && close($type);
my $tree=gitread('ls-tree','-r','-z','--full-tree',$commit);
my ($count,$total)=(0,0);
binmode STDOUT;
{
    local $/="\0";
    while(my $line=<$tree>) {
        die "entry" unless $line =~ /\A100644 blob ([0-9a-f]{40})\t([A-Za-z0-9_.\/-]{1,259})\0\z/;
        my ($oid,$path)=($1,$2);
        my @parts=split('/', $path, -1);
        die "path" if @parts>4 || grep { !/\A[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}\z/ } @parts;
        die "count" if ++$count>8;
        my $sizefh=gitread('cat-file','-s',$oid);
        my $size;
        { local $/="\n"; $size=<$sizefh>; }
        die "size" unless close($sizefh) && defined($size) && $size =~ /\A[0-9]{1,8}\n\z/;
        $size=0+$size;
        die "bound" if $size>4096 || ($total+=$size)>8192;
        my $blob=gitread('cat-file','blob',$oid);
        my $data='';
        while(length($data)<$size) {
            my $n=read($blob,my $buf,$size-length($data));
            die "truncated" unless $n;
            $data.=$buf;
        }
        die "blob mismatch" unless read($blob,my $extra,1)==0 && close($blob);
        print "$size $path\n",$data or die "write";
    }
}
die "tree failed" unless close($tree);
print "END\n" or die "write";
