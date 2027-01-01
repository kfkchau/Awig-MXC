"""Lab-only fixed N05 lifetime history and N03 document admission."""
from receipt_contract import check as require


class Admission:
    """Private host-side association. The current event position belongs to the host."""
    def __init__(self,broker,check_open):
        self.broker, self.check_open = broker, check_open
        self.position = 1
        self.bindings = {}
        self.checked = 0

    def advance(self,kind,program,proc=None):
        require((kind,program) == (("load",41),("load",42),("end",41),("load",41),
                                   ("shed",41),("end",42),("load",41),("load",41))[self.position-1],
                "unreviewed history")
        old = self.bindings.pop(program,None)
        if old:
            self.broker.finish(old[1])
        self.position += 1
        if kind == "load":
            require(proc is not None and proc.poll() is None, "missing process")
            token = self.broker.start({41:"editor",42:"editor2"}[program])
            self.bindings[program] = (proc,token)
            return token

    def request(self,program,proc,token,*,known=True,document="document1"):
        if type(document) is not str or document not in ("document","document1"):
            return "closed"
        if type(program) is not int or program not in (41,42):
            return "closed"
        if type(known) is not bool or not self.check_open(program,self.position,int(known)):
            return "closed"
        live = self.bindings.get(program)
        if not live or proc is not live[0] or token is not live[1] or proc.poll() is not None:
            return "wrong launch"
        self.checked += 1
        try:
            self.broker.read(token,document)
        except ValueError as error:
            if str(error) == "expired job":
                return "expired job"
            require(str(error) == "read refused","unexpected broker error")
            return "policy refusal"
        return "allowed"
