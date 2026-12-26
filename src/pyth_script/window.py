from collections import defaultdict, deque
from datetime import datetime, timedelta

from .event import Event


class Window:
    win_time: timedelta
    event_queue: dict[str, deque[tuple[datetime, Event]]]
    threshold: int

    def __init__(self, window: int, threshold: int):
        self.win_time = timedelta(seconds=window)
        self.event_queue = defaultdict(lambda: deque())
        self.threshold = threshold

    def manage(self, event: Event):
        limit = event.timestamp - self.win_time
        elements = self.event_queue[event.source_ip]
        while elements and elements[0][0] < limit: elements.popleft()
        elements.append((event.timestamp, event))

    def insert(self,event: Event) -> bool:
        self.manage(event)
        # devuelve True en CADA evento mientras la entidad siga por encima
        # del umbral, no solo en el primero. La deduplicacion/cooldown para que
        # una rafaga larga genere un unico aviso va en la capa de avisos.
        if len(self.event_queue[event.source_ip]) >= self.threshold:
            return True
        return False
        


