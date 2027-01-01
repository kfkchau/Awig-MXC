"""Local, in-memory personal category settings for the two synthetic lab users."""

import argparse
from dataclasses import asdict, dataclass, replace
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from delegated_regions import ACTORS, ALL, CATEGORIES, DOCUMENTS, Profile, TENANTS, USERS, permitted, protected


@dataclass(frozen=True)
class CategoryRef:
    user: str
    slot: int


@dataclass(frozen=True)
class CategorySettings:
    ref: CategoryRef
    name: str
    documents: tuple[str, ...]


@dataclass(frozen=True)
class Proposal:
    user: str
    categories: tuple[CategorySettings, ...]
    assignments: tuple[tuple[str, CategoryRef], ...]


@dataclass(frozen=True)
class DocumentRight:
    document: str
    state: str
    sources: tuple[str, ...]
    reasons: tuple[str, ...]


def updated(items, index, value):
    return items[:index] + (value,) + items[index + 1:]


def document_index(document):
    return DOCUMENTS.index(document)


@dataclass(frozen=True)
class Panel:
    user: str
    names: tuple[str, ...]
    profile: Profile

    @property
    def owner(self):
        return USERS.index(self.user)

    @property
    def actors(self):
        return ACTORS[self.owner * 5:self.owner * 5 + 5]

    def category_index(self, ref):
        if ref.user != self.user or type(ref.slot) is not int or ref.slot not in (0, 1):
            raise ValueError("Choose a category belonging to this user.")
        return 2 * self.owner + ref.slot

    def actor_index(self, actor):
        if actor not in self.actors:
            raise ValueError("Choose an agent belonging to this user.")
        return ACTORS.index(actor)

    def bounds(self):
        return (("System cap", self.profile.ceiling), ("User boundary", TENANTS[self.owner]),
                ("User cap", self.profile.users[self.owner]))

    def inherited_locks(self, document):
        flag = 1 << document_index(document)
        return tuple(label for label, mask in self.bounds() if not mask & flag)

    def rename(self, ref, name):
        index = self.category_index(ref)
        name = name.strip()
        if not 1 <= len(name) <= 28 or not name.isprintable():
            raise ValueError("Use 1–28 printable characters for a category name.")
        other = 2 * self.owner + 1 - ref.slot
        if name.casefold() == self.names[other].casefold():
            raise ValueError("Choose a name distinct from your other category.")
        return replace(self, names=updated(self.names, index, name))

    def set_permission(self, ref, document, enabled):
        index = self.category_index(ref)
        if type(enabled) is not bool:
            raise ValueError("Choose a checked or unchecked permission.")
        if self.inherited_locks(document):
            raise ValueError("This permission is locked by an inherited bound.")
        flag = 1 << document_index(document)
        old = self.profile.categories[index]
        mask = old | flag if enabled else old & ~flag
        return replace(self, profile=replace(self.profile, categories=updated(self.profile.categories, index, mask)))

    def assign(self, actor, ref):
        self.category_index(ref)
        index = self.actor_index(actor)
        membership = updated(self.profile.membership, index, ref.slot)
        return replace(self, profile=replace(self.profile, membership=membership))

    def category(self, ref):
        index = self.category_index(ref)
        mask = self.profile.categories[index]
        documents = tuple(doc for j, doc in enumerate(DOCUMENTS)
                          if mask & (1 << j) and not self.inherited_locks(doc))
        return CategorySettings(ref, self.names[index], documents)

    def proposal(self):
        categories = tuple(self.category(CategoryRef(self.user, slot)) for slot in range(2))
        assignments = tuple((actor, CategoryRef(self.user, self.profile.membership[self.actor_index(actor)]))
                            for actor in self.actors)
        return Proposal(self.user, categories, assignments)

    def rights(self, actor):
        i = self.actor_index(actor)
        effective = protected(self.profile, i)
        direct = permitted(self.profile, i)
        slot = self.profile.membership[i]
        masks = self.bounds() + (("Category setting", self.profile.categories[2 * self.owner + slot]),
                                ("Agent limit", self.profile.agents[i]), ("Task limit", self.profile.tasks[i]))
        rights = []
        for j, document in enumerate(DOCUMENTS):
            flag = 1 << j
            # Dependencies precede their output and retain their own labels.
            closure = set(self.profile.origins[j])
            for source in range(j - 1, -1, -1):
                if source in closure:
                    closure.update(self.profile.origins[source])
            sources = tuple(DOCUMENTS[source] for source in sorted(closure))
            reasons = tuple(label for label, mask in masks if not mask & flag)
            missing = tuple(f"Source label {DOCUMENTS[source]} is blocked"
                            for source in sorted(closure) if not direct & (1 << source))
            state = "Allowed" if effective & flag else "Lineage limited" if direct & flag else "Blocked"
            rights.append(DocumentRight(document, state, sources, reasons + missing))
        return tuple(rights)


def demo(user):
    if user not in USERS:
        raise ValueError("Choose north or south.")
    ceiling = ALL ^ (1 << 2)
    users = (ALL ^ (1 << 3), ALL ^ (1 << 7))
    caps = tuple(ceiling & tenant & cap for tenant, cap in zip(TENANTS, users, strict=True))
    profile = Profile(ceiling, users, (caps[0], caps[0] & ~(1 << 1), caps[1], caps[1] & ~(1 << 5)),
                      (0, 0, 1, 1, 0) * 2,
                      (ALL, ALL & ~(1 << 0), ALL, ALL, ALL, ALL, ALL & ~(1 << 4), ALL, ALL, ALL),
                      (ALL, ALL, ALL, ALL & ~(1 << 8), ALL) * 2,
                      ((),) * 8 + ((0,), (8, 4)))
    return Panel(user, tuple(name.title() for options in CATEGORIES for name in options), profile)


def show_panel(model, save=None, *, smoke=False):
    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    if smoke:
        root.withdraw()
    root.title(f"Personal agent settings · {model.user.title()}")
    root.geometry("1060x760")
    root.minsize(900, 710)
    root.configure(background="#e8edf3")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background="#e8edf3")
    style.configure("Card.TFrame", background="#ffffff")
    style.configure("TLabel", background="#e8edf3", foreground="#19283c", font=("Segoe UI", 10))
    style.configure("Card.TLabel", background="#ffffff")
    style.configure("Title.TLabel", font=("Segoe UI Semibold", 23))
    style.configure("Heading.TLabel", background="#ffffff", font=("Segoe UI Semibold", 13))
    style.configure("TCheckbutton", background="#ffffff", foreground="#19283c")
    style.configure("Treeview", rowheight=27, fieldbackground="#ffffff", font=("Segoe UI", 10))
    style.map("Treeview", background=[("selected", "#20456a")], foreground=[("selected", "#ffffff")])

    body = ttk.Frame(root, padding=24)
    body.pack(fill="both", expand=True)
    ttk.Label(body, text="Personal agent settings", style="Title.TLabel").pack(anchor="w")
    storage = "Save to local lab journal" if save else "Changes stay in memory"
    ttk.Label(body, text=f"{model.user.title()}  ·  Simulation  ·  {storage}").pack(anchor="w", pady=(3, 18))
    cards = ttk.Frame(body)
    cards.pack(fill="both", expand=True)
    cards.columnconfigure(0, weight=2)
    cards.columnconfigure(1, weight=3)
    cards.rowconfigure(0, weight=1)
    categories = ttk.Frame(cards, padding=16, style="Card.TFrame")
    categories.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
    agents = ttk.Frame(cards, padding=16, style="Card.TFrame")
    agents.grid(row=0, column=1, sticky="nsew", padx=(8, 0))
    status = tk.StringVar()
    ttk.Label(body, textvariable=status).pack(anchor="w", pady=(8, 0))

    ttk.Label(categories, text="Your categories", style="Heading.TLabel").pack(anchor="w")
    category_pick = ttk.Combobox(categories, state="readonly")
    category_pick.pack(fill="x", pady=(10, 6))
    name_editor = ttk.Frame(categories, style="Card.TFrame")
    name_editor.pack(fill="x")
    name = ttk.Entry(name_editor)
    name.pack(side="left", fill="x", expand=True)
    checks = ttk.Frame(categories, style="Card.TFrame")
    checks.pack(fill="x", pady=10)

    ttk.Label(agents, text="Agent access", style="Heading.TLabel").pack(anchor="w")
    actor_pick = ttk.Combobox(agents, state="readonly", values=model.actors)
    actor_pick.pack(fill="x", pady=(10, 6))
    actor_pick.current(0)
    assignment = ttk.Combobox(agents, state="readonly")
    assignment.pack(fill="x", pady=(0, 10))
    grid = ttk.Treeview(agents, columns=("document", "access"), show="headings", height=10, selectmode="browse")
    grid.heading("document", text="Document label")
    grid.heading("access", text="Effective access")
    grid.column("document", width=155)
    grid.column("access", width=165)
    grid.tag_configure("Allowed", background="#eaf6ef", foreground="#255641")
    grid.tag_configure("Lineage limited", background="#fff3da", foreground="#775117")
    grid.tag_configure("Blocked", background="#f7e9e9", foreground="#773a47")
    grid.pack(fill="x")
    details = ttk.Label(agents, style="Card.TLabel", wraplength=380, justify="left")
    details.pack(anchor="w", pady=(12, 0))

    def edit(callback, message):
        nonlocal model
        try:
            model = callback()
        except ValueError as error:
            status.set(str(error))
        else:
            status.set(message)
        refresh()

    def show_detail(_event=None):
        selection = grid.selection()
        if selection:
            right = next(row for row in model.rights(actor_pick.get()) if row.document == selection[0])
            reasons = " · ".join(right.reasons) if right.reasons else "All applicable permissions allow access."
            sources = "\nSource labels include " + ", ".join(right.sources) if right.sources else ""
            details.configure(text=reasons + sources)

    def refresh(_event=None):
        slot = max(0, category_pick.current())
        saved = grid.selection()
        ref = CategoryRef(model.user, slot)
        category = model.category(ref)
        options = tuple(item.name for item in model.proposal().categories)
        category_pick.configure(values=options)
        category_pick.current(slot)
        name.delete(0, "end")
        name.insert(0, category.name)
        for item in checks.winfo_children():
            item.destroy()
        for j, document in enumerate(DOCUMENTS):
            locks = model.inherited_locks(document)
            enabled = tk.BooleanVar(value=document in category.documents)
            button = ttk.Checkbutton(checks, text=document, variable=enabled,
                                     command=lambda doc=document, var=enabled: edit(
                                         lambda: model.set_permission(ref, doc, var.get()), "Permission updated."))
            button.state(["disabled"] if locks else ["!disabled"])
            button.grid(row=j, column=0, sticky="w", pady=3)
            button.permission = enabled
            if locks:
                ttk.Label(checks, text=" · ".join(locks), style="Card.TLabel").grid(row=j, column=1, sticky="w", padx=4)
        actor = actor_pick.get()
        assignment.configure(values=options)
        assignment.current(model.profile.membership[model.actor_index(actor)])
        grid.delete(*grid.get_children())
        for row in model.rights(actor):
            grid.insert("", "end", iid=row.document, values=(row.document, row.state), tags=(row.state,))
        grid.selection_set(saved[0] if saved else DOCUMENTS[0])
        show_detail()

    def preview():
        window = tk.Toplevel(root)
        window.title("Settings proposal · Simulation")
        window.configure(background="#e8edf3")
        text = tk.Text(window, width=72, height=29, padx=16, pady=12, background="#ffffff", foreground="#19283c")
        text.pack(fill="both", expand=True, padx=14, pady=14)
        text.insert("1.0", json.dumps(asdict(model.proposal()), indent=2))
        text.configure(state="disabled")

    ttk.Button(name_editor, text="Rename", command=lambda: edit(
        lambda: model.rename(CategoryRef(model.user, category_pick.current()), name.get()), "Category renamed."
    )).pack(side="left", padx=(6, 0))
    ttk.Button(categories, text="View proposal", command=preview).pack(anchor="w", pady=4)
    if save:
        def commit():
            try:
                revision = save(model.proposal())
            except Exception as error:
                status.set(f"Save failed. Reopen the panel to check the journal. {error}")
            else:
                status.set(f"Saved lab settings at revision {revision}.")
        ttk.Button(categories, text="Save lab settings", command=commit).pack(anchor="w", pady=4)
    category_pick.bind("<<ComboboxSelected>>", refresh)
    actor_pick.bind("<<ComboboxSelected>>", refresh)
    assignment.bind("<<ComboboxSelected>>", lambda _event: edit(
        lambda: model.assign(actor_pick.get(), CategoryRef(model.user, assignment.current())), "Agent assigned."
    ))
    grid.bind("<<TreeviewSelect>>", show_detail)
    refresh()
    if smoke:
        root.update_idletasks()
        if len(grid.get_children()) != 10 or len(model.actors) != 5:
            raise ValueError("incomplete panel")
        root.destroy()
        return
    root.mainloop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--user", choices=USERS, default="north")
    show_panel(demo(parser.parse_args().user))


if __name__ == "__main__":
    main()
