// src/pages/LeaderboardPage.tsx
// Three leaderboards on one page: the users with the most scans, the users who found the most
// malware, and the most dangerous files. Which one is shown, and the time range, live in the
// URL (?board=malware&period=week), so a refresh or a copied link shows the same view.
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { getFileLeaderboard, getUserLeaderboard } from "../lib/api";
import { useAuth } from "../lib/authContext";
import { BOARDS, PERIODS } from "../types/leaderboard";
import type {
  Board,
  FileLeaderboard,
  Period,
  UserEntry,
  UserLeaderboard,
} from "../types/leaderboard";
import { EmptyState, ErrorMessage, Loading } from "../components/ui/States";

const BOARD_LABELS: Record<Board, string> = {
  scans: "Most scans",
  malware: "Most malware found",
  files: "Most dangerous files",
};

const PERIOD_LABELS: Record<Period, string> = {
  week: "This week",
  month: "This month",
  all: "All time",
};

/** The answer for one view: a ranking of users, a ranking of files, or an error. */
type Loaded =
  | { key: string; users: UserLeaderboard }
  | { key: string; files: FileLeaderboard }
  | { key: string; error: string };

function readBoard(value: string | null): Board {
  return BOARDS.find((board) => board === value) ?? "scans";
}

function readPeriod(value: string | null): Period {
  return PERIODS.find((period) => period === value) ?? "all";
}

export default function LeaderboardPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const board = readBoard(searchParams.get("board"));
  const period = readPeriod(searchParams.get("period"));
  const { user, loading: authLoading } = useAuth();
  const userId = user?.id ?? null;
  // The list depends on the tab, the range, and who is signed in (for "your rank").
  const key = `${board}|${period}|${userId ?? ""}`;
  const [loaded, setLoaded] = useState<Loaded | null>(null);

  useEffect(() => {
    let active = true; // ignore the answer if the view changed before it arrived

    const request =
      board === "files"
        ? getFileLeaderboard(period).then((files) => ({ key, files }))
        : getUserLeaderboard(board, period).then((users) => ({ key, users }));

    request
      .then((answer) => {
        if (active) setLoaded(answer);
      })
      .catch((err: Error) => {
        if (active) setLoaded({ key, error: err.message });
      });

    return () => {
      active = false;
    };
  }, [board, period, key]);

  /** Changing a tab or the range keeps the other one. The defaults are not written. */
  function show(changes: { board?: Board; period?: Period }) {
    const next = new URLSearchParams();
    const nextBoard = changes.board ?? board;
    const nextPeriod = changes.period ?? period;
    if (nextBoard !== "scans") next.set("board", nextBoard);
    if (nextPeriod !== "all") next.set("period", nextPeriod);
    setSearchParams(next);
  }

  // The answer only counts if it is for the view we are on now.
  const ready = loaded !== null && loaded.key === key ? loaded : null;

  let content;
  if (ready === null) {
    content = <Loading label="Loading the leaderboard..." />;
  } else if ("error" in ready) {
    content = <ErrorMessage message={ready.error} />;
  } else if ("files" in ready) {
    content = <FilesTable board={ready.files} />;
  } else {
    content = <UsersTable
        board={ready.users}
        metric={board}
        signedIn={user !== null}
        authLoading={authLoading}
      />;
  }

  return (
    <div className="leaderboard">
      <div className="leaderboard__controls">
        <div className="toggle" role="group" aria-label="Leaderboard">
          {BOARDS.map((name) => (
            <button
              key={name}
              type="button"
              className={`toggle__option ${name === board ? "toggle__option--active" : ""}`}
              aria-pressed={name === board}
              onClick={() => show({ board: name })}
            >
              {BOARD_LABELS[name]}
            </button>
          ))}
        </div>
        <div className="toggle" role="group" aria-label="Time range">
          {PERIODS.map((name) => (
            <button
              key={name}
              type="button"
              className={`toggle__option ${name === period ? "toggle__option--active" : ""}`}
              aria-pressed={name === period}
              onClick={() => show({ period: name })}
            >
              {PERIOD_LABELS[name]}
            </button>
          ))}
        </div>
      </div>
      {content}
    </div>
  );
}

function UsersTable({
  board,
  metric,
  signedIn,
  authLoading,
}: {
  board: UserLeaderboard;
  metric: Board;
  signedIn: boolean;
  /** The session is still being checked: do not tell the user to log in yet. */
  authLoading: boolean;
}) {
  const countLabel = metric === "malware" ? "Malware found" : "Scans";
  // "Your rank" is shown under the list, unless the user is already in it.
  const meOutside = board.me !== null && !board.entries.some((entry) => entry.is_me);

  if (board.entries.length === 0) {
    return (
      <EmptyState>
        <p>
          {metric === "malware"
            ? "Nobody has found malware in this time range yet."
            : "No scans in this time range yet."}
        </p>
        <Link to="/scans/upload">Upload a file to get on the board</Link>
      </EmptyState>
    );
  }

  return (
    <>
      <div className="board-wrapper">
        <table className="board">
          <thead>
            <tr>
              <th>Rank</th>
              <th>User</th>
              <th className="board__number">{countLabel}</th>
            </tr>
          </thead>
          <tbody>
            {board.entries.map((entry) => (
              <UserRow key={`${entry.rank}-${entry.name}`} entry={entry} />
            ))}
            {meOutside && board.me && (
              <>
                <tr className="board__gap" aria-hidden="true">
                  <td colSpan={3}>…</td>
                </tr>
                <UserRow entry={board.me} />
              </>
            )}
          </tbody>
        </table>
      </div>
      {!signedIn && !authLoading && (
        <p className="muted">
          <Link to="/login">Log in</Link> to see your own rank.
        </p>
      )}
      {signedIn && board.me === null && (
        <p className="muted">
          You are not ranked yet: nothing counts for you in this time range.
        </p>
      )}
    </>
  );
}

function UserRow({ entry }: { entry: UserEntry }) {
  return (
    <tr className={entry.is_me ? "board__me" : undefined}>
      <td>{entry.rank}</td>
      <td>
        {entry.name}
        {entry.is_me && <span className="muted"> (you)</span>}
      </td>
      <td className="board__number">{entry.count}</td>
    </tr>
  );
}

function FilesTable({ board }: { board: FileLeaderboard }) {
  if (board.entries.length === 0) {
    return (
      <EmptyState>
        <p>No dangerous file in this time range.</p>
      </EmptyState>
    );
  }

  return (
    <div className="board-wrapper">
      <table className="board">
        <thead>
          <tr>
            <th>Rank</th>
            <th>File</th>
            <th>Uploaded by</th>
            <th className="board__number">Score</th>
          </tr>
        </thead>
        <tbody>
          {board.entries.map((entry) => (
            <tr key={entry.scan_id}>
              <td>{entry.rank}</td>
              <td className="board__file">
                <Link to={`/scans/${entry.scan_id}`}>{entry.file_name}</Link>
              </td>
              <td>{entry.owner ?? <span className="muted">Anonymous</span>}</td>
              <td className="board__number">
                <strong>{entry.score}</strong>/100
                {entry.level && <span className="muted board__level"> {entry.level}</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
