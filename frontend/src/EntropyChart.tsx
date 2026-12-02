import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';

export default function EntropyChart({ data }: { data: Array<{ block: number; entropy: number }> }) {
  return <div className="entropy-chart"><ResponsiveContainer width="100%" height={150}><BarChart data={data} margin={{ top: 8, right: 4, bottom: 0, left: -20 }}><CartesianGrid stroke="#26313e" vertical={false} /><XAxis dataKey="block" stroke="#7e91a3" tick={{ fontSize: 10 }} /><YAxis domain={[0, 8]} stroke="#7e91a3" tick={{ fontSize: 10 }} /><Tooltip contentStyle={{ background: '#0f151d', border: '1px solid #26313e', color: '#dbe4ed' }} formatter={(entry: unknown) => [typeof entry === 'number' ? entry.toFixed(4) : String(entry ?? '—'), 'Entropy']} labelFormatter={label => `Block ${label}`} /><Bar dataKey="entropy" fill="#43d9e8" radius={[2, 2, 0, 0]} /></BarChart></ResponsiveContainer></div>;
}
