/*
 * This file and its contents are supplied under the terms of the
 * Common Development and Distribution License ("CDDL"), version 1.0.
 * You may only use this file in accordance with the terms of version
 * 1.0 of the CDDL.
 *
 * A full copy of the text of the CDDL should have accompanied this
 * source.  A copy of the CDDL is also available via the Internet at
 * http://www.illumos.org/license/CDDL.
 */

/*
 * Copyright 2026 Jason King
 */

/*
 * Tests for how svc.periodicd schedules periodic and scheduled services
 * (usr/src/cmd/svc/periodic/sched.c, which is built into this program).
 *
 * Each case sets up a schedule and a starting time, then works out the
 * service's runs one after another, as svc.periodicd does: the first with
 * svc_first_run(), and each later one with svc_after_run() at the time of
 * the run before it. The random parts of scheduling (jitter, and where in
 * its window a scheduled service first runs) are made to always pick the
 * start of their range, so every run time is predictable.
 *
 * Scheduled services are checked against the wall clock time of each run,
 * including its timezone abbreviation, so that it is clear which side of a
 * daylight saving change a run falls on. The daylight saving cases use the
 * America/Chicago changes of 8 March 2026 (02:00 CST becomes 03:00 CDT) and
 * 1 November 2026 (02:00 CDT becomes 01:00 CST), and Europe/London's of 29
 * March 2026 and 25 October 2026.
 *
 * Run with -v to see every run time, including those of passing cases.
 */

#include <sys/ccompile.h>
#include <err.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include "periodic.h"

/*
 * What sched.c needs from the rest of svc.periodicd.
 */
int64_t boot_time = 1000000;
mutex_t tz_lock = ERRORCHECKMUTEX;

static bool verbose;
static int failures;

void
logmsg(const char *fmt, ...)
{
	va_list ap;

	if (!verbose) {
		return;
	}
	va_start(ap, fmt);
	(void) printf("\tlog: ");
	(void) vprintf(fmt, ap);
	(void) printf("\n");
	va_end(ap);
}

void
panic(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	(void) vfprintf(stderr, fmt, ap);
	va_end(ap);
	(void) fputc('\n', stderr);
	abort();
}

/*
 * These replace libc's for sched.c, so that the jitter of a periodic
 * service is always 0, and a scheduled service always first runs at the
 * start of its window (or now, if that is later).
 */
uint32_t
arc4random(void)
{
	return (0);
}

uint32_t
arc4random_uniform(uint32_t upper __unused)
{
	return (0);
}

static const char *chi = "America/Chicago";
static const char *lon = "Europe/London";
static const char *kol = "Asia/Kolkata";

static void
set_tz(const char *tz)
{
	if (setenv("TZ", tz, 1) != 0) {
		err(EXIT_FAILURE, "failed to set TZ");
	}
	tzset();
}

/*
 * The time of the given wall clock time in tz. isdst picks which of a
 * repeated time is meant (0 for standard time, 1 for daylight saving
 * time), or -1 for a time that isn't repeated.
 */
static time_t
at(const char *tz, int y, int mon, int d, int h, int min, int sec, int isdst)
{
	struct tm tm = { 0 };
	time_t t;

	set_tz(tz);
	tm.tm_year = y - 1900;
	tm.tm_mon = mon - 1;
	tm.tm_mday = d;
	tm.tm_hour = h;
	tm.tm_min = min;
	tm.tm_sec = sec;
	tm.tm_isdst = isdst;
	t = mktime(&tm);
	set_tz("UTC");

	if (t == (time_t)-1) {
		errx(EXIT_FAILURE, "bad time %d-%d-%d %d:%d:%d in %s", y, mon,
		    d, h, min, sec, tz);
	}
	return (t);
}

/* t as wall clock time in tz, e.g. "Sun 2026-11-01 01:30:00 CDT" */
static const char *
fmt(time_t t, const char *tz)
{
	static char buf[4][64];
	static uint_t n;
	char *b = buf[n++ % 4];
	struct tm tm;

	if (t == 0) {
		return ("never");
	}
	set_tz(tz != NULL ? tz : "UTC");
	(void) localtime_r(&t, &tm);
	(void) strftime(b, sizeof (buf[0]), "%a %F %T %Z", &tm);
	set_tz("UTC");
	return (b);
}

/*
 * Scheduled services.
 */

/* Start a schedule: as get_scheduled_data() does before reading one */
static void
sinit(scheduled_data_t *s, const char *tz, sched_unit_t interval)
{
	bzero(s, sizeof (*s));
	s->ss_name = "test";
	s->ss_interval = interval;
	s->ss_frequency = 1;
	s->ss_offset = -1;
	s->ss_timezone = (char *)tz;
	for (uint_t f = 0; f < SF_NUM; f++) {
		*sched_field(s, f) = SCHED_IVAL_NONE;
	}
}

static void
svc_init(periodic_svc_t *svc, periodic_svctype_t type, void *data)
{
	bzero(svc, sizeof (*svc));
	svc->ps_fmri = "svc:/test/periodic:default";
	svc->ps_type = type;
	if (type == PST_PERIODIC) {
		svc->ps_u.psu_periodic = data;
	} else {
		svc->ps_u.psu_scheduled = data;
	}
	svc->ps_saved_boot = boot_time;
}

static void
result(const char *desc, bool ok)
{
	if (ok) {
		(void) printf("TEST PASSED: %s\n", desc);
	} else {
		(void) printf("TEST FAILED: %s\n", desc);
		failures++;
	}
}

/*
 * Check the runs that follow s's first run, the svc_first_run() of a
 * service started in the given way at now. expect is the run times in
 * order, as fmt() gives them, ending with NULL; "never" means s never runs
 * again.
 */
static void
sched_runs(const char *desc, periodic_svc_t *svc, periodic_start_t how,
    time_t now, const char * const *expect)
{
	scheduled_data_t *s = svc->ps_u.psu_scheduled;
	const char *tz = s->ss_timezone;
	bool ok = true;

	if (verbose) {
		(void) printf("%s (now %s)\n", desc, fmt(now, tz));
	}

	svc_first_run(svc, how, now);
	for (uint_t i = 0; expect[i] != NULL; i++) {
		const char *got = fmt(s->ss_next_run, tz);

		if (verbose) {
			(void) printf("\trun %u: %s\n", i, got);
		}
		if (strcmp(got, expect[i]) != 0) {
			(void) printf("\trun %u: expected %s, got %s\n", i,
			    expect[i], got);
			ok = false;
			break;
		}
		if (s->ss_next_run == 0) {
			break;
		}
		now = s->ss_next_run;
		s->ss_last_run = now;
		svc_after_run(svc, now);
	}

	result(desc, ok);
}

/* sched_runs() for a schedule coming online for the first time */
static void
sched_case(const char *desc, scheduled_data_t *s, time_t now,
    const char * const *expect)
{
	periodic_svc_t svc;

	svc_init(&svc, PST_SCHEDULED, s);
	sched_runs(desc, &svc, PSTART_ONLINE, now, expect);
}

#define	RUNS(...)	((const char * const []) { __VA_ARGS__, NULL })

static void
test_scheduled(void)
{
	scheduled_data_t s;

	/* Simple schedules */
	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	sched_case("daily, hour 3", &s, at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Wed 2026-10-14 03:00:00 CDT", "Thu 2026-10-15 03:00:00 CDT",
	    "Fri 2026-10-16 03:00:00 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	sched_case("daily, hour 3, starting within the hour", &s,
	    at(chi, 2026, 10, 13, 3, 30, 0, -1),
	    RUNS("Tue 2026-10-13 03:30:00 CDT", "Wed 2026-10-14 03:30:00 CDT"));

	sinit(&s, chi, SU_WEEK);
	s.ss_day = 3;
	s.ss_hour = 2;
	sched_case("weekly, Tuesday hour 2", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Tue 2026-10-20 02:00:00 CDT", "Tue 2026-10-27 02:00:00 CDT",
	    "Tue 2026-11-03 02:00:00 CST"));

	sinit(&s, chi, SU_MONTH);
	s.ss_day = 3;
	sched_case("monthly, first Tuesday", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Tue 2026-11-03 00:00:00 CST", "Tue 2026-12-01 00:00:00 CST",
	    "Tue 2027-01-05 00:00:00 CST", "Tue 2027-02-02 00:00:00 CST"));

	sinit(&s, chi, SU_MONTH);
	s.ss_day = 6;
	s.ss_weekday_of_month = -1;
	s.ss_hour = 22;
	sched_case("monthly, last Friday at hour 22", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Fri 2026-10-30 22:00:00 CDT", "Fri 2026-11-27 22:00:00 CST",
	    "Fri 2026-12-25 22:00:00 CST", "Fri 2027-01-29 22:00:00 CST"));

	sinit(&s, chi, SU_MONTH);
	s.ss_day_of_month = -1;
	s.ss_hour = 23;
	s.ss_minute = 59;
	sched_case("monthly, last day at 23:59", &s,
	    at(chi, 2026, 1, 15, 10, 0, 0, -1),
	    RUNS("Sat 2026-01-31 23:59:00 CST", "Sat 2026-02-28 23:59:00 CST",
	    "Tue 2026-03-31 23:59:00 CDT", "Thu 2026-04-30 23:59:00 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_month = 1;
	sched_case("daily, in January only", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Fri 2027-01-01 00:00:00 CST", "Sat 2027-01-02 00:00:00 CST",
	    "Sun 2027-01-03 00:00:00 CST"));

	sinit(&s, chi, SU_YEAR);
	s.ss_week_of_year = -1;
	s.ss_day = 2;
	sched_case("yearly, Monday of the last ISO week", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Mon 2026-12-28 00:00:00 CST", "Mon 2027-12-27 00:00:00 CST",
	    "Mon 2028-12-25 00:00:00 CST"));

	sinit(&s, chi, SU_YEAR);
	s.ss_month = 2;
	s.ss_day_of_month = 30;
	sched_case("yearly, 30 February (never)", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1), RUNS("never"));

	sinit(&s, kol, SU_HOUR);
	s.ss_minute = 15;
	sched_case("hourly at :15, Asia/Kolkata", &s,
	    at(kol, 2026, 10, 13, 10, 20, 0, -1),
	    RUNS("Tue 2026-10-13 11:15:00 IST", "Tue 2026-10-13 12:15:00 IST",
	    "Tue 2026-10-13 13:15:00 IST"));

	sinit(&s, NULL, SU_MINUTE);
	sched_case("every minute, system timezone", &s,
	    at("UTC", 2026, 10, 13, 10, 20, 30, -1),
	    RUNS("Tue 2026-10-13 10:20:30 UTC", "Tue 2026-10-13 10:21:30 UTC",
	    "Tue 2026-10-13 10:22:30 UTC"));

	/* Frequencies greater than 1 */
	sinit(&s, chi, SU_DAY);
	s.ss_frequency = 2;
	s.ss_year = 2026;
	s.ss_month = 10;
	s.ss_day_of_month = 1;
	s.ss_hour = 5;
	sched_case("every 2 days from 1 October 2026, hour 5", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Thu 2026-10-15 05:00:00 CDT", "Sat 2026-10-17 05:00:00 CDT",
	    "Mon 2026-10-19 05:00:00 CDT"));

	sinit(&s, chi, SU_WEEK);
	s.ss_frequency = 2;
	s.ss_year = 2026;
	s.ss_week_of_year = 40;
	s.ss_day = 2;
	s.ss_hour = 9;
	sched_case("every 2 weeks from ISO week 40 2026, Monday hour 9", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Mon 2026-10-26 09:00:00 CDT", "Mon 2026-11-09 09:00:00 CST",
	    "Mon 2026-11-23 09:00:00 CST"));

	sinit(&s, chi, SU_MONTH);
	s.ss_frequency = 3;
	s.ss_year = 2026;
	s.ss_month = 1;
	s.ss_day_of_month = 31;
	sched_case("every 3 months from January 2026, day 31", &s,
	    at(chi, 2026, 2, 1, 0, 0, 0, -1),
	    RUNS("Fri 2026-07-31 00:00:00 CDT", "Sat 2026-10-31 00:00:00 CDT",
	    "Sun 2027-01-31 00:00:00 CST", "Sat 2027-07-31 00:00:00 CDT"));

	sinit(&s, chi, SU_YEAR);
	s.ss_frequency = 2;
	s.ss_year = 2030;
	sched_case("every 2 years from 2030", &s,
	    at(chi, 2026, 10, 13, 10, 0, 0, -1),
	    RUNS("Tue 2030-01-01 00:00:00 CST", "Thu 2032-01-01 00:00:00 CST"));

	/*
	 * Daily schedules across daylight saving changes: a time skipped
	 * when the clock springs forward runs at the first time after the
	 * change, and a repeated time runs at its first occurrence.
	 */
	sinit(&s, chi, SU_DAY);
	s.ss_hour = 2;
	s.ss_minute = 30;
	sched_case("daily 02:30, spring forward", &s,
	    at(chi, 2026, 3, 6, 12, 0, 0, -1),
	    RUNS("Sat 2026-03-07 02:30:00 CST", "Sun 2026-03-08 03:00:00 CDT",
	    "Mon 2026-03-09 02:30:00 CDT", "Tue 2026-03-10 02:30:00 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 2;
	sched_case("daily, hour 2, spring forward", &s,
	    at(chi, 2026, 3, 6, 12, 0, 0, -1),
	    RUNS("Sat 2026-03-07 02:00:00 CST", "Sun 2026-03-08 03:00:00 CDT",
	    "Mon 2026-03-09 02:00:00 CDT", "Tue 2026-03-10 02:00:00 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 1;
	s.ss_minute = 30;
	sched_case("daily 01:30, fall back", &s,
	    at(chi, 2026, 10, 30, 12, 0, 0, -1),
	    RUNS("Sat 2026-10-31 01:30:00 CDT", "Sun 2026-11-01 01:30:00 CDT",
	    "Mon 2026-11-02 01:30:00 CST", "Tue 2026-11-03 01:30:00 CST"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 1;
	sched_case("daily, hour 1, fall back", &s,
	    at(chi, 2026, 10, 30, 12, 0, 0, -1),
	    RUNS("Sat 2026-10-31 01:00:00 CDT", "Sun 2026-11-01 01:00:00 CDT",
	    "Mon 2026-11-02 01:00:00 CST", "Tue 2026-11-03 01:00:00 CST"));

	sinit(&s, lon, SU_DAY);
	s.ss_hour = 1;
	s.ss_minute = 15;
	sched_case("Europe/London daily 01:15, spring forward", &s,
	    at(lon, 2026, 3, 27, 12, 0, 0, -1),
	    RUNS("Sat 2026-03-28 01:15:00 GMT", "Sun 2026-03-29 02:00:00 BST",
	    "Mon 2026-03-30 01:15:00 BST", "Tue 2026-03-31 01:15:00 BST"));

	sinit(&s, lon, SU_DAY);
	s.ss_hour = 1;
	s.ss_minute = 15;
	sched_case("Europe/London daily 01:15, fall back", &s,
	    at(lon, 2026, 10, 23, 12, 0, 0, -1),
	    RUNS("Sat 2026-10-24 01:15:00 BST", "Sun 2026-10-25 01:15:00 BST",
	    "Mon 2026-10-26 01:15:00 GMT", "Tue 2026-10-27 01:15:00 GMT"));

	/*
	 * Hours and minutes are wall clock hours and minutes: an hour or
	 * minute that is repeated when the clock falls back runs once, and
	 * one skipped when it springs forward doesn't run.
	 */
	sinit(&s, chi, SU_HOUR);
	s.ss_minute = 30;
	sched_case("hourly at :30, fall back", &s,
	    at(chi, 2026, 11, 1, 0, 0, 0, -1),
	    RUNS("Sun 2026-11-01 00:30:00 CDT", "Sun 2026-11-01 01:30:00 CDT",
	    "Sun 2026-11-01 02:30:00 CST", "Sun 2026-11-01 03:30:00 CST"));

	sinit(&s, chi, SU_HOUR);
	s.ss_minute = 30;
	sched_case("hourly at :30, spring forward", &s,
	    at(chi, 2026, 3, 8, 0, 0, 0, -1),
	    RUNS("Sun 2026-03-08 00:30:00 CST", "Sun 2026-03-08 01:30:00 CST",
	    "Sun 2026-03-08 03:30:00 CDT", "Sun 2026-03-08 04:30:00 CDT"));

	sinit(&s, chi, SU_HOUR);
	sched_case("hourly, fall back", &s,
	    at(chi, 2026, 11, 1, 0, 10, 0, -1),
	    RUNS("Sun 2026-11-01 00:10:00 CDT", "Sun 2026-11-01 01:10:00 CDT",
	    "Sun 2026-11-01 02:10:00 CST", "Sun 2026-11-01 03:10:00 CST"));

	sinit(&s, chi, SU_HOUR);
	s.ss_minute = 30;
	sched_case("hourly at :30, starting in the repeated hour", &s,
	    at(chi, 2026, 11, 1, 1, 10, 0, 0),
	    RUNS("Sun 2026-11-01 02:30:00 CST", "Sun 2026-11-01 03:30:00 CST"));

	sinit(&s, lon, SU_HOUR);
	s.ss_minute = 15;
	sched_case("Europe/London hourly at :15, fall back", &s,
	    at(lon, 2026, 10, 25, 0, 0, 0, -1),
	    RUNS("Sun 2026-10-25 00:15:00 BST", "Sun 2026-10-25 01:15:00 BST",
	    "Sun 2026-10-25 02:15:00 GMT", "Sun 2026-10-25 03:15:00 GMT"));

	sinit(&s, chi, SU_HOUR);
	s.ss_frequency = 2;
	s.ss_year = 2026;
	s.ss_month = 10;
	s.ss_day_of_month = 31;
	s.ss_hour = 0;
	s.ss_minute = 0;
	sched_case("every 2 hours, fall back", &s,
	    at(chi, 2026, 10, 31, 23, 30, 0, -1),
	    RUNS("Sun 2026-11-01 00:00:00 CDT", "Sun 2026-11-01 02:00:00 CST",
	    "Sun 2026-11-01 04:00:00 CST", "Sun 2026-11-01 06:00:00 CST"));

	sinit(&s, chi, SU_HOUR);
	s.ss_frequency = 2;
	s.ss_year = 2026;
	s.ss_month = 3;
	s.ss_day_of_month = 7;
	s.ss_hour = 0;
	s.ss_minute = 0;
	sched_case("every 2 hours, spring forward", &s,
	    at(chi, 2026, 3, 7, 23, 30, 0, -1),
	    RUNS("Sun 2026-03-08 00:00:00 CST", "Sun 2026-03-08 03:00:00 CDT",
	    "Sun 2026-03-08 04:00:00 CDT", "Sun 2026-03-08 06:00:00 CDT"));

	sinit(&s, chi, SU_MINUTE);
	sched_case("every minute, fall back", &s,
	    at(chi, 2026, 11, 1, 1, 57, 30, 1),
	    RUNS("Sun 2026-11-01 01:57:30 CDT", "Sun 2026-11-01 01:58:30 CDT",
	    "Sun 2026-11-01 01:59:30 CDT", "Sun 2026-11-01 02:00:30 CST"));

	sinit(&s, chi, SU_MINUTE);
	sched_case("every minute, starting in the repeated hour", &s,
	    at(chi, 2026, 11, 1, 1, 10, 0, 0),
	    RUNS("Sun 2026-11-01 02:00:00 CST", "Sun 2026-11-01 02:01:00 CST"));

	sinit(&s, chi, SU_MINUTE);
	sched_case("every minute, spring forward", &s,
	    at(chi, 2026, 3, 8, 1, 58, 0, -1),
	    RUNS("Sun 2026-03-08 01:58:00 CST", "Sun 2026-03-08 01:59:00 CST",
	    "Sun 2026-03-08 03:00:00 CDT"));

	sinit(&s, chi, SU_MINUTE);
	s.ss_hour = 1;
	s.ss_minute = 59;
	sched_case("every minute, hour 1 minute 59, fall back", &s,
	    at(chi, 2026, 11, 1, 0, 0, 0, -1),
	    RUNS("Sun 2026-11-01 01:59:00 CDT", "Mon 2026-11-02 01:59:00 CST",
	    "Tue 2026-11-03 01:59:00 CST"));

	sinit(&s, chi, SU_MINUTE);
	s.ss_frequency = 20;
	s.ss_year = 2026;
	s.ss_month = 10;
	s.ss_day_of_month = 31;
	s.ss_hour = 0;
	s.ss_minute = 0;
	sched_case("every 20 minutes, fall back", &s,
	    at(chi, 2026, 11, 1, 1, 15, 0, 1),
	    RUNS("Sun 2026-11-01 01:20:00 CDT", "Sun 2026-11-01 01:40:00 CDT",
	    "Sun 2026-11-01 02:00:00 CST", "Sun 2026-11-01 02:20:00 CST"));
}

/*
 * Scheduled services after an outage, and after svc.periodicd restarts.
 * The schedule is daily at hour 3; its saved next run was the run at
 * 03:17:42 of 10 October, which was missed.
 */
static void
test_scheduled_restart(void)
{
	scheduled_data_t s;
	periodic_svc_t svc;
	time_t now = at(chi, 2026, 10, 13, 10, 0, 0, -1);
	time_t missed = at(chi, 2026, 10, 10, 3, 17, 42, -1);

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	s.ss_next_run = missed;
	svc_init(&svc, PST_SCHEDULED, &s);
	svc.ps_saved_boot = boot_time - 1;
	sched_runs("outage: the saved schedule continues", &svc,
	    PSTART_ONLINE, now,
	    RUNS("Wed 2026-10-14 03:17:42 CDT", "Thu 2026-10-15 03:17:42 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	s.ss_recover = true;
	s.ss_next_run = missed;
	svc_init(&svc, PST_SCHEDULED, &s);
	svc.ps_saved_boot = boot_time - 1;
	sched_runs("outage, recover: a missed run runs at once", &svc,
	    PSTART_ONLINE, now,
	    RUNS("Tue 2026-10-13 10:00:00 CDT", "Wed 2026-10-14 03:17:42 CDT",
	    "Thu 2026-10-15 03:17:42 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	s.ss_recover = true;
	s.ss_next_run = at(chi, 2026, 10, 14, 3, 17, 42, -1);
	svc_init(&svc, PST_SCHEDULED, &s);
	svc.ps_saved_boot = boot_time - 1;
	sched_runs("outage, recover, nothing missed", &svc, PSTART_ONLINE, now,
	    RUNS("Wed 2026-10-14 03:17:42 CDT", "Thu 2026-10-15 03:17:42 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	s.ss_next_run = missed;
	svc_init(&svc, PST_SCHEDULED, &s);
	sched_runs("svc.periodicd restarted: the saved schedule continues",
	    &svc, PSTART_RESUME, now,
	    RUNS("Wed 2026-10-14 03:17:42 CDT", "Thu 2026-10-15 03:17:42 CDT"));

	sinit(&s, chi, SU_DAY);
	s.ss_hour = 3;
	s.ss_next_run = missed;
	svc_init(&svc, PST_SCHEDULED, &s);
	sched_runs("restarted during this boot: a new first run", &svc,
	    PSTART_ONLINE, now,
	    RUNS("Wed 2026-10-14 03:00:00 CDT", "Thu 2026-10-15 03:00:00 CDT"));
}

/*
 * Periodic services. Times are in seconds from T0.
 */
#define	T0	((int64_t)1800000000)

static void
pinit(periodic_data_t *p, uint64_t period, uint64_t delay, bool persistent)
{
	bzero(p, sizeof (*p));
	p->ps_period = period;
	p->ps_delay = delay;
	p->ps_persistent = persistent;
}

/*
 * Check p's runs as sched_runs() does. expect is the run times, in seconds
 * from T0, ending with INT64_MIN.
 */
static void
periodic_case(const char *desc, periodic_data_t *p, bool recover,
    bool outage, periodic_start_t how, int64_t now, const int64_t *expect)
{
	periodic_svc_t svc;
	bool ok = true;

	svc_init(&svc, PST_PERIODIC, p);
	svc.ps_exec.pe_recover = recover;
	if (outage) {
		svc.ps_saved_boot = boot_time - 1;
	}

	if (verbose) {
		(void) printf("%s (now T0%+lld)\n", desc, (longlong_t)now);
	}

	svc_first_run(&svc, how, T0 + now);
	for (uint_t i = 0; expect[i] != INT64_MIN; i++) {
		int64_t got = p->ps_next_run - T0;

		if (verbose) {
			(void) printf("\trun %u: T0%+lld\n", i,
			    (longlong_t)got);
		}
		if (got != expect[i]) {
			(void) printf("\trun %u: expected T0%+lld, got "
			    "T0%+lld\n", i, (longlong_t)expect[i],
			    (longlong_t)got);
			ok = false;
			break;
		}
		p->ps_last_run = p->ps_next_run;
		svc_after_run(&svc, p->ps_next_run);
	}

	result(desc, ok);
}

#define	TIMES(...)	((const int64_t []) { __VA_ARGS__, INT64_MIN })

static void
test_periodic(void)
{
	periodic_data_t p;

	pinit(&p, 3600, 60, false);
	periodic_case("first enabled: after delay, then every period", &p,
	    false, false, PSTART_ONLINE, 0, TIMES(60, 3660, 7260));

	/* Saved before an outage: next run 10000 seconds ago */
	pinit(&p, 3600, 60, false);
	p.ps_next_run = T0 - 10000;
	periodic_case("outage, not persistent: as if first enabled", &p,
	    true, true, PSTART_ONLINE, 0, TIMES(60, 3660));

	pinit(&p, 3600, 60, true);
	p.ps_next_run = T0 - 10000;
	periodic_case("outage, persistent: the saved schedule continues", &p,
	    false, true, PSTART_ONLINE, 0, TIMES(800, 4400, 8000));

	pinit(&p, 3600, 60, true);
	p.ps_next_run = T0 - 10000;
	periodic_case("outage, persistent, recover: runs at once, then "
	    "continues", &p, true, true, PSTART_ONLINE, 0,
	    TIMES(0, 800, 4400));

	pinit(&p, 3600, 60, true);
	p.ps_next_run = T0 + 500;
	periodic_case("outage, persistent, recover, nothing missed", &p,
	    true, true, PSTART_ONLINE, 0, TIMES(500, 4100));

	pinit(&p, 3600, 60, true);
	p.ps_next_run = T0 - 10000;
	periodic_case("restarted during this boot: as if first enabled", &p,
	    true, false, PSTART_ONLINE, 0, TIMES(60, 3660));

	pinit(&p, 3600, 60, false);
	p.ps_last_run = T0 - 10000;
	p.ps_next_run = T0 - 6400;
	periodic_case("svc.periodicd restarted: from the last run", &p,
	    false, false, PSTART_RESUME, 0, TIMES(800, 4400));

	pinit(&p, 3600, 60, false);
	p.ps_next_run = T0 + 1000;
	periodic_case("svc.periodicd restarted before the first run", &p,
	    false, false, PSTART_RESUME, 0, TIMES(1000, 4600));
}

int
main(int argc, char *argv[])
{
	int c;

	while ((c = getopt(argc, argv, "v")) != -1) {
		switch (c) {
		case 'v':
			verbose = true;
			break;
		default:
			(void) fprintf(stderr, "Usage: %s [-v]\n", argv[0]);
			return (EXIT_FAILURE);
		}
	}

	set_tz("UTC");

	test_scheduled();
	test_scheduled_restart();
	test_periodic();

	if (failures != 0) {
		(void) printf("%d tests failed\n", failures);
		return (EXIT_FAILURE);
	}
	(void) printf("All tests passed\n");
	return (EXIT_SUCCESS);
}
