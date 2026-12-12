interface Point {
  bucket: string;
  events: number;
  incidents: number;
}

function label(bucket: string): string {
  const date = new Date(bucket);
  if (Number.isNaN(date.getTime())) return bucket;
  return `${String(date.getHours()).padStart(2, '0')}:00`;
}

export default function TimelineChart({ data }: { data: Point[] }) {
  const max = Math.max(1, ...data.map((point) => point.events));
  return (
    <div className="timeline-chart">
      <div className="timeline-chart__legend">
        <span><i className="dot dot--events" /> أحداث</span>
        <span><i className="dot dot--incidents" /> حوادث</span>
      </div>
      <div className="timeline-chart__bars" dir="ltr">
        {data.map((point, index) => {
          const height = Math.max(2, Math.round((point.events / max) * 100));
          const incidentHeight = Math.min(100, point.incidents * 12);
          return (
            <div key={point.bucket} className="timeline-chart__bar" title={`${point.bucket} — أحداث ${point.events}، حوادث ${point.incidents}`}>
              <div className="timeline-chart__event" style={{ height: `${height}%` }}>
                {point.incidents > 0 ? (
                  <span className="timeline-chart__incident" style={{ height: `${incidentHeight}%` }} />
                ) : null}
              </div>
              {index % 3 === 0 ? <span className="timeline-chart__label">{label(point.bucket)}</span> : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
