"""When to renew. Pure arithmetic on UTC seconds: no files, no clock of its own, so every rule here can be tried offline.

An identity lives ISSUE_FOR seconds (contract.py). `renew_at` in every record stays the end minus LAST, as all readers expect: it is the last
attempt, and from then on no new job is let in. A one-day identity is tried much earlier, again and again, so that a NODEB login that needs
the owner, or a failed signing, costs nothing as long as one attempt before the end succeeds."""
from contract import ISSUE_FOR

LAST = 1200                 # the last attempt, before the end. Also `renew_at`
LEAD = 4*3600               # the first attempt, before the end
EVERY = 900                 # from one attempt to the next
OPEN = 300                  # an attempt may begin this long after its time
QUIET = ((12*60+20, 13*60), (13*60+20, 14*60), (22*60, 22*60+45))        # minutes of the UTC day. The owner's NODEB login ends about 22:15


def quiet(at):
    minute = at % 86400 // 60
    return any(begin <= minute < end for begin, end in QUIET)


def attempts(began, end):
    """Every time at which a successor may be begun, in order. The last one is always `end - LAST`, also in a quiet time.
    A lead is never more than a third of either lifetime, so a one-hour identity is renewed once, exactly as before."""
    last = end-LAST
    lead = min(LEAD, (end-began)//3, ISSUE_FOR//3)
    early = [at for at in range(end-lead, last-OPEN-60, EVERY) if not quiet(at)] if lead > LAST else []
    return (*early, last)


def missed(at, now, began, end):
    """This attempt's time to begin is over and another one comes."""
    return at != attempts(began, end)[-1] and now >= at+OPEN


def may_cut(now, end):
    """A staged successor may be switched in at any time from its own attempt on, but in a quiet time only if there is no later chance."""
    return now >= end-LAST or not quiet(now)
