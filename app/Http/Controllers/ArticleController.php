<?php

namespace App\Http\Controllers;

use App\Models\Article;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Gate;

class ArticleController extends Controller
{
    public function index(Request $request)
    {
        // Implicit Read Access: Require at least ONE KB permission to view the management grid
        if (!Auth::user()->can('create_kb_articles') &&
            !Auth::user()->can('edit_kb_articles') &&
            !Auth::user()->can('delete_kb_articles') &&
            !Auth::user()->can('publish_kb_articles')) {
            abort(403, 'You do not have permission to access the Knowledge Base portal.');
        }

        $query = Article::query();

        if ($request->filled('search')) {
            $query->where('title', 'like', "%{$request->search}%");
        }

        $articles = $query->latest()->paginate(15)->withQueryString();

        return view('articles.index', compact('articles'));
    }

    public function create()
    {
        Gate::authorize('create_kb_articles');
        return view('articles.create');
    }

    public function store(Request $request)
    {
        Gate::authorize('create_kb_articles');

        $validated = $request->validate([
            'title' => 'required|string|max:255',
            'content' => 'required|string',
        ]);

        // Only users with the publish permission can set it to active immediately
        $validated['is_published'] = Auth::user()->can('publish_kb_articles') ? $request->has('is_published') : false;

        $article = Article::create($validated);

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Created KB Article',
            'target_type' => 'Article',
            'target_id' => $article->id,
            'new_value' => $article->title,
        ]);

        return redirect()->route('articles.index')->with('success', 'Article saved successfully.');
    }

    public function edit(Article $article)
    {
        Gate::authorize('edit_kb_articles');
        return view('articles.edit', compact('article'));
    }

    public function update(Request $request, Article $article)
    {
        Gate::authorize('edit_kb_articles');

        $validated = $request->validate([
            'title' => 'required|string|max:255',
            'content' => 'required|string',
        ]);

        // Only allow changing the publish status if they have permission
        if (Auth::user()->can('publish_kb_articles')) {
            $validated['is_published'] = $request->has('is_published');
        }

        $article->update($validated);

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Updated KB Article',
            'target_type' => 'Article',
            'target_id' => $article->id,
            'new_value' => $article->title,
        ]);

        return redirect()->route('articles.index')->with('success', 'Article updated successfully.');
    }

    public function destroy(Article $article)
    {
        Gate::authorize('delete_kb_articles');

        \App\Models\AuditLog::create([
            'user_id' => Auth::id(),
            'action' => 'Deleted KB Article',
            'target_type' => 'Article',
            'target_id' => $article->id,
            'old_value' => $article->title,
        ]);

        $article->delete();

        return back()->with('success', 'Article deleted successfully.');
    }
}
