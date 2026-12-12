import { useEffect, useState } from 'react';
import { get, type Activity, type Scan, type ScanResult } from './api';
import type { FeedConnection } from './ScanProgress';

type Feed = { id: string; scan?: Scan; report?: ScanResult; activity: Activity[]; connection: FeedConnection };

export function useScanFeed(id: string): Feed {
  const [feed, setFeed] = useState<Feed>({ id: '', activity: [], connection: 'idle' });
  useEffect(() => {
    if (!id) return;
    let disposed = false;
    let ended = false;
    let resultLoaded = false;
    let lastEvent = 0;
    let lastRead = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    setFeed({ id, activity: [], connection: 'connecting' });
    const update = (apply: (current: Feed) => Feed) => {
      if (!disposed) setFeed(current => current.id === id ? apply(current) : current);
    };
    const refresh = async (includeResult = false) => {
      const read = ++lastRead;
      try {
        const path = '/scans/' + id;
        if (includeResult) {
          const report = await get<ScanResult>(path + '/result');
          resultLoaded = true;
          if (read === lastRead) update(current => ({ ...current, scan: report, report }));
        } else {
          const scan = await get<Scan>(path);
          if (read === lastRead) update(current => ({ ...current, scan }));
        }
      } catch {
        // A reconnect or subsequent event triggers a fresh read of the scan.
      }
    };
    const stream = new EventSource('/api/scans/' + id + '/events');
    const connection = (value: FeedConnection) => update(current => ({ ...current, connection: value }));
    const networkChanged = () => {
      if (ended) {
        if (navigator.onLine && !resultLoaded) void refresh(true);
      } else if (!navigator.onLine) {
        connection('offline');
      } else {
        connection(stream.readyState === EventSource.OPEN ? 'live' : 'reconnecting');
      }
    };
    window.addEventListener('online', networkChanged);
    window.addEventListener('offline', networkChanged);
    void refresh();
    stream.onopen = () => { connection('live'); void refresh(); };
    stream.onerror = () => connection(!navigator.onLine ? 'offline' : stream.readyState === EventSource.CLOSED ? 'closed' : 'reconnecting');
    stream.onmessage = event => {
      const item = JSON.parse(event.data) as Activity;
      if (item.id <= lastEvent) return;
      lastEvent = item.id;
      update(current => ({ ...current, activity: [...current.activity, item] }));
      if (timer === undefined) timer = setTimeout(() => { timer = undefined; void refresh(); }, 160);
    };
    stream.addEventListener('finished', () => {
      ended = true;
      stream.close();
      clearTimeout(timer);
      connection('finished');
      void refresh(true);
    });
    return () => {
      disposed = true;
      clearTimeout(timer);
      stream.close();
      window.removeEventListener('online', networkChanged);
      window.removeEventListener('offline', networkChanged);
    };
  }, [id]);
  return feed.id === id ? feed : { id, activity: [], connection: id ? 'connecting' : 'idle' };
}
