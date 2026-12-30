"""The one size of the development seat on @@REMOTE_NODE@@ and the physical cores it may use. The only place that says so: @@DEFAULT_TEAM@@, the site,
the box and the Mac controller import it, and the tests compare the unit file, devslot.json and @@DEFAULT_TEAM@@'s copy with it.
A seat takes four whole cores out of POOL. The site picks them once per ticket. Cores 1 and 3 stay with @@DEFAULT_TEAM@@; 10 and 11 stay with resident services."""
PHYSICAL_CORES = 12
ALLOCATABLE = tuple(range(10))                                  # physical cores 0-9; 10 and 11 (siblings 22 and 23) stay with resident services
TIERS = {(4, 16384): dict(cores=(0, 2, 4, 5), disk_mib=30720, open=True)}
MOST = (4, 16384)                                               # what @@DEFAULT_TEAM@@ assumes when it cannot tell
CORES = TIERS[MOST]["cores"]                                    # taken first
POOL = CORES+(6, 7, 8, 9)                                       # in this order
UNIT = "lf-dev-seat.service"


def threads(cores):
    """Both threads of every physical core: twelve cores, the sibling of n is n+12."""
    return sorted(n+more for n in cores for more in (0, PHYSICAL_CORES))


def tier(limits):
    row = TIERS.get((limits["cpus"], limits["memory_mib"]))
    if not row or not row["open"] or limits["disk_mib"] != row["disk_mib"]:
        raise ValueError("this development size is not open on @@REMOTE_NODE@@")
    return row


def allowed(cores, among=POOL):
    """Is this one seat's set: as many whole cores as the size has, ascending, none twice, all out of the pool?"""
    cores = list(cores)
    return len(cores) == len(CORES) and all(type(n) is int for n in cores) and cores == sorted(set(cores) & set(among))


def choose(free, among=POOL):
    """The first free cores in the pool's order, ascending; None when there are not enough."""
    got = [n for n in among if n in free][:len(CORES)]
    return sorted(got) if len(got) == len(CORES) else None
