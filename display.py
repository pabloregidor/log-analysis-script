from rich.console import Console
from rich.table import Table

from event import Event

console = Console()


def mostrar_evento(ev: Event) -> None:
    tabla = Table(title="Evento", show_header=True, header_style="bold cyan")
    tabla.add_column("Campo")
    tabla.add_column("Valor")
    tabla.add_row("timestamp", ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"))
    tabla.add_row("source_ip", ev.source_ip)
    tabla.add_row("host", ev.host)
    tabla.add_row("event_type", ev.event_type)
    tabla.add_row("source", ev.source)
    if ev.username:
        tabla.add_row("username", ev.username)
    if ev.method:
        tabla.add_row("method", ev.method)
    if ev.path:
        tabla.add_row("path", ev.path)
    if ev.status_code is not None:
        color = "red" if ev.status_code >= 400 else "green"
        tabla.add_row("status_code", f"[{color}]{ev.status_code}[/{color}]")
    if ev.user_agent:
        tabla.add_row("user_agent", ev.user_agent)
    console.print(tabla)
    console.print(f"[dim]raw: {ev.raw}[/dim]")