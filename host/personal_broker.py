"""In-process broker for synthetic personal settings. Never dispatches Windows rights."""
from dataclasses import asdict, replace
from threading import RLock

from delegated_regions import ACTORS, DOCUMENTS, USERS, protected
from live_journal import Buffering, Journal, encode
from personal_panel import demo, CategoryRef
from receipt_contract import check


def apply_preferences(base, user, data):
    # Rebuild only personal fields on the broker's own immutable parent state.
    check(user in USERS and type(data) is dict and data.get("user") == user, "wrong user")
    owner = USERS.index(user)
    current = replace(base, user=user)
    names = list(current.names)
    masks = list(current.profile.categories)
    for slot, entry in zip((0, 1), data["categories"], strict=True):
        index = 2 * owner + slot
        name = entry["name"]
        check(isinstance(name, str) and name == name.strip() and name.isprintable() and
              1 <= len(name) <= 28, "invalid name")
        names[index] = name
        masks[index] = 0
        for doc in entry["documents"]:
            check(not current.inherited_locks(doc), "outside parent region")
            masks[index] |= 1 << DOCUMENTS.index(doc)
    check(names[2*owner].casefold() != names[2*owner+1].casefold(), "ambiguous categories")
    current = replace(current, names=tuple(names), profile=replace(current.profile, categories=tuple(masks)))
    for actor, ref in data["assignments"]:
        current = current.assign(actor, CategoryRef(**ref))
    check(encode(data) == encode(asdict(current.proposal())), "unrecognized or noncanonical settings")
    return current


class PersonalBroker:
    """Single writer. A request can observe the policy but cannot install another one."""
    @staticmethod
    def initial_panel():
        return demo(USERS[0])

    def __init__(self, path, *, create=False, tuning=Buffering()):
        self.lock = RLock()
        self.log = Journal(path, create=create, tuning=tuning)
        self._base = self.initial_panel()
        self._jobs = {}
        self._reports = {}
        try:
            genesis = dict(kind="start", schema="awig.personal-lab/1", root=asdict(self._base))
            if create:
                self.head = self.log.commit(self.log.heads["control"], genesis)
            else:
                history = self.log.history
                check(history and encode(history[0]) == encode(genesis), "wrong or missing initial snapshot")
                self._validate_profile(self._base.profile)
                for record in history[1:]:
                    check(set(record) == {"kind","user","proposal"} and record["kind"] == "personal",
                          "unsupported record")
                    self._base = apply_preferences(self._base, record["user"], record["proposal"])
                    self._validate_profile(self._base.profile)
                self.head = self.log.heads["control"]
        except Exception:
            self.log.close()
            raise

    def view(self, user):
        with self.lock:
            check(user in USERS, "unknown user")
            return replace(self._base, user=user), self.head

    def request_change(self, actor, document):
        """An agent can leave a suggestion. This can never install a grant."""
        with self.lock:
            check(actor in ACTORS and document in DOCUMENTS, "unknown request")
            self.log.note(dict(kind="suggestion", actor=actor, document=document), self.head)
            return "recorded for review"

    def save(self, user, proposal, expected):
        with self.lock:
            check(expected == self.head, "stale settings")
            data = asdict(proposal)
            candidate = apply_preferences(self._base, user, data)
            self._validate_profile(candidate.profile)
            event = dict(kind="personal", user=user, proposal=data)
            head = self.log.commit(expected, event)  # durable before it becomes visible
            self._base, self.head = candidate, head
            self._jobs.clear()  # even an apparently identical replacement invalidates a session
            return head

    def _validate_profile(self, profile):
        """A broker backed by precomputed decisions can restrict available profiles."""

    def _allows(self, actor, doc):
        i = ACTORS.index(actor)
        return bool(protected(self._base.profile, i) & (1 << DOCUMENTS.index(doc)))

    def request(self, actor, doc):
        with self.lock:
            allowed = self._allows(actor, doc)
            self.log.note(dict(kind="query", actor=actor, document=doc, allowed=allowed), self.head)
            return allowed

    def start(self, actor):
        with self.lock:
            check(actor in ACTORS, "unknown actor")
            token = object()
            self._jobs[token] = (actor, set())
            return token

    def read(self, token, doc):
        with self.lock:
            check(token in self._jobs, "expired job")
            actor, observed = self._jobs[token]
            check(self.request(actor, doc), "read refused")
            observed.add(doc)
            return "SYNTHETIC-" + doc

    def _report_inputs(self, token, dest):
        check(token in self._jobs, "expired job")
        actor, inputs = self._jobs[token]
        check(inputs and self.request(actor, dest), "empty or inaccessible report")
        return actor, frozenset(inputs | {dest})

    def report(self, token, dest):
        # The producer cannot supply or erase a list of origins. The host collects reads.
        with self.lock:
            _, inputs = self._report_inputs(token, dest)
            key = object()
            self._reports[key] = inputs
            return key

    def receive(self, token, key):
        with self.lock:
            check(token in self._jobs and key in self._reports, "unknown report or expired job")
            self._authorize_sources(token, self._reports[key])
            self._jobs[token][1].update(self._reports[key])
            return "SYNTHETIC-REPORT"

    def _authorize_sources(self, token, sources):
        check(token in self._jobs, "expired job")
        actor, _ = self._jobs[token]
        allowed = all(self._allows(actor, doc) for doc in sources)
        self.log.note(dict(kind="report-check", actor=actor, labels=sorted(sources),
                           allowed=allowed), self.head)
        check(allowed, "origin restricted")

    def finish(self, token):
        with self.lock:
            self._jobs.pop(token, None)

    def close(self):
        with self.lock:
            self._jobs.clear()
            self._reports.clear()
            self.log.close()
