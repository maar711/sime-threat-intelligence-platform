interface Props {
  total: number;
  limit: number;
  offset: number;
  onChange: (offset: number) => void;
}

export default function Pagination({ total, limit, offset, onChange }: Props) {
  const page = Math.floor(offset / limit) + 1;
  const pages = Math.max(1, Math.ceil(total / limit));
  return (
    <div className="pagination">
      <span>
        صفحة {page} من {pages} · {total.toLocaleString('ar-YE')} سجل
      </span>
      <div className="pagination__actions">
        <button type="button" className="btn btn--ghost" disabled={offset <= 0} onClick={() => onChange(Math.max(0, offset - limit))}>
          السابق
        </button>
        <button
          type="button"
          className="btn btn--ghost"
          disabled={offset + limit >= total}
          onClick={() => onChange(offset + limit)}
        >
          التالي
        </button>
      </div>
    </div>
  );
}
