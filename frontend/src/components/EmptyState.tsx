export default function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="empty-state">
      <div className="empty-state__mark" aria-hidden="true">∅</div>
      <strong>{title}</strong>
      {hint ? <span>{hint}</span> : null}
    </div>
  );
}
