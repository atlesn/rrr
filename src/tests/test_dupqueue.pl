#!/usr/bin/perl -w

package main;

use rrr::rrr_helper;
use rrr::rrr_helper::rrr_message;
use rrr::rrr_helper::rrr_settings;
use rrr::rrr_helper::rrr_debug;

my $dbg = { };
bless $dbg, rrr::rrr_helper::rrr_debug;

my $sent = 0;

sub source {
	my $message = shift;

	if ($sent == 0) {
		print "Sending xx\n";
		$message->{'topic'} = "xx";
		$message->send();

		$sent++;

		return 1;
	}
	elsif ($sent == 2) {
		return 1;
	}

	my @topics = qw/aa bb cc dd ee aa bb cc dd ee ee dd cc bb aa/;

	foreach my $topic (@topics) {
		print "Sending $topic\n";
		$message->{'topic'} = $topic;
		$message->send();
	}

	print "Sending empties\n";

	$message->{'topic'} = "";
	$message->send();

	$message->{'topic'} = "";
	$message->send();

	$sent++;

	return 1;
}

my $rpos = 0;

sub process {
	my $message = shift;

	my $topic = $message->{'topic'};

	print "Topic: '$topic'\n";

	if ($rpos == 0) {
		die unless $topic eq "xx";
		sleep(3);
	}
	elsif ($rpos == 1) {
		die unless $topic eq "ee";
	}
	elsif ($rpos == 2) {
		die unless $topic eq "dd";
	}
	elsif ($rpos == 3) {
		die unless $topic eq "cc";
	}
	elsif ($rpos == 4) {
		die unless $topic eq "bb";
	}
	elsif ($rpos == 5) {
		die unless $topic eq "aa";
	}
	elsif ($rpos == 6) {
		die unless $topic eq "";
	}
	elsif ($rpos == 7) {
		die unless $topic eq "";
		$message->{'topic'} = 'test-result';
		$message->send();
	}
	else {
		die ("Too many messages");
	}

	$rpos++;

	return 1;
}
