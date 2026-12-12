export default function Loading({ label = 'جارٍ التحميل…' }: { label?: string }) {
  return (
    <div className="loading">
      <span className="loading__spinner" />
      <span>{label}</span>
    </div>
  );
}
