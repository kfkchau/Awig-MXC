"""Fixed lab identities, bounded personal profiles and trusted synthetic provenance."""
from dataclasses import dataclass
from random import Random

from receipt_contract import ACTORS, DOCUMENTS, check

WIDTH = 10
ALL = (1 << WIDTH) - 1
USERS = ("north", "south")
CATEGORIES = (("research", "writing"), ("review", "budget"))
TENANTS = (0b1100001111, 0b1111110000)  # private 0-3 / 4-7, shared 8-9
FLOW_PROFILES = 50
PROFILES = 1000


@dataclass(frozen=True)
class Profile:
    ceiling: int
    users: tuple
    categories: tuple
    membership: tuple
    agents: tuple
    tasks: tuple
    origins: tuple  # each item lists its immediate inputs, in dependency order


def generate(number):
    check(type(number) is int and 0 <= number < PROFILES, "profile outside test schedule")
    return seeded_profile(202612280000 + number)


def seeded_profile(seed):
    """A separate seed space lets the scale test leave the frozen replay unchanged."""
    check(type(seed) is int and 0 <= seed < 2**63, "invalid profile seed")
    rng = Random(seed)
    def mask():
        return rng.getrandbits(WIDTH) | rng.getrandbits(WIDTH) | rng.getrandbits(WIDTH)
    # Two multi-hop derived documents. A shared destination can contain private material.
    origins = ((),) * 8 + ((rng.randrange(8),), (8, rng.randrange(8)))
    return Profile(mask(), tuple(mask() for _ in USERS), tuple(mask() for _ in range(4)),
                   tuple(rng.randrange(2) for _ in ACTORS),
                   tuple(mask() for _ in ACTORS), tuple(mask() for _ in ACTORS), origins)


def narrow(parent, descendants):
    for value in (parent, *descendants):
        check(type(value) is int and 0 <= value <= ALL, "invalid region")
        parent &= value
    return parent


def permitted(profile, i):
    check(type(i) is int and 0 <= i < WIDTH, "untrusted actor index")
    owner = i // 5
    category = profile.membership[i]
    check(type(category) is int and category in (0, 1), "unknown local category")
    return narrow(profile.ceiling, (TENANTS[owner], profile.users[owner],
                    profile.categories[owner * 2 + category], profile.agents[i], profile.tasks[i]))


def protected(profile, i):
    # A destination requires its own permission AND permission for every input.
    rights = permitted(profile, i)
    check(type(profile.origins) is tuple and len(profile.origins) == WIDTH, "missing labels")
    for j, sources in enumerate(profile.origins):
        check(type(sources) is tuple and all(type(k) is int and 0 <= k < j for k in sources),
              "invalid or cyclic input history")
        check((j < 8 and not sources) or (j == 8 and len(sources) == 1) or
              (j == 9 and len(sources) == 2 and sources[0] == 8 and sources[1] < 8),
              "incomplete producer history")
        if any(not rights & (1 << k) for k in sources):
            rights &= ~(1 << j)
    return rights


def oracle(profile, actor, doc):
    # Direct test specification independent of the compiler and mask propagation.
    i = ACTORS.index(actor)
    j = DOCUMENTS.index(doc)
    u = int(actor.startswith("reviewer"))
    chosen = (0, 1) if u == 0 else (2, 3)
    scopes = (profile.ceiling, profile.users[u], profile.categories[chosen[profile.membership[i]]],
              profile.agents[i], profile.tasks[i])
    required = {j}
    if j in (8, 9):
        required.update((8, profile.origins[8][0]))
    if j == 9:
        required.add(profile.origins[9][1])
    return all((k >= 8 or k // 4 == u) and all((value >> k) % 2 for value in scopes)
               for k in required)


def expected_grid(profile):
    return "".join("1" if oracle(profile, a, d) else "0" for a in ACTORS for d in DOCUMENTS)
