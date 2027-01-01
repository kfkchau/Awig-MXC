"""One bounded owner change for v0.1. Clients have only the two read operations."""
from broker_profiles import profiles
from external_receipt import ControlPoint, ExternalControl, externally_witnessed_control
from launch_admission import Admission
from personal_panel import CategoryRef, demo
from receipt_contract import check
from report_broker import GateBroker


class InitiallyDenied(GateBroker):
    @staticmethod
    def initial_panel():
        return demo("north").set_permission(CategoryRef("north",0),"document1",False)

    def grant(self):
        view,head = self.view("north")
        changed = view.set_permission(CategoryRef("north",0),"document1",True)
        check((changed.profile,view.profile)==profiles(),"grant outside verified scope")
        return self.save("north",changed.proposal(),head)


class ClientAdmission(Admission):
    """Admission decisions and control changes share one broker lock."""
    def __init__(self,owner,check_open):
        super().__init__(owner._broker,check_open)
        self._owner=owner

    def request(self,program,proc,token,*,known=True,document="document1"):
        request=super().request
        return self._owner._read(lambda _:request(program,proc,token,known=known,document=document))


class OwnerControl(ExternalControl):
    """Only the host holds this object. Client packets have no control opcode."""
    def _change(self,expected,grant,boundary):
        with self._broker.lock:
            check(type(expected) is ControlPoint and self.point==expected,"stale change")
            check(self.allowed("editor","document1") != grant,"duplicate change")
            if grant:
                return self._transition(expected,self._broker.grant,boundary,"grant")
            return super().withdraw(expected,_test_boundary=boundary)

    def grant(self,expected,*,_test_boundary=lambda stage:None):
        return self._change(expected,True,_test_boundary)

    def withdraw(self,expected,*,_test_boundary=lambda stage:None):
        return self._change(expected,False,_test_boundary)

    def clients(self,check_open):
        return ClientAdmission(self,check_open)


def open_owner(local,retained,tables,*,initialize=False):
    check(len(tables)==2 and set(tables)==set(profiles()),"expected exactly two verified profiles")
    return externally_witnessed_control(local,retained,tables,initialize=initialize,
                                       broker_factory=InitiallyDenied,route_factory=OwnerControl)
