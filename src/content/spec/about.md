# About

## 团队

<style>
    .users-grid {
        display: grid;
        grid-template-columns: repeat(2, 1fr);
        gap: 1.25rem;
        margin: 1rem 0 2rem;
    }

    .profile-card {
        background-color: var(--btn-regular-bg);
        border-radius: 1rem;
        padding: 0.75rem;
        border: 1px solid var(--line-divider);
        transition: transform 0.25s ease, box-shadow 0.25s ease, border-color 0.25s ease, background-color 0.25s ease;
    }

    .profile-card:hover {
        transform: translateY(-3px);
        background-color: var(--btn-regular-bg-hover);
        box-shadow: 0 8px 20px rgba(0, 0, 0, 0.08);
    }

    .profile-link {
        display: flex;
        align-items: center;
        text-decoration: none;
        color: inherit;
        padding: 0.5rem;
        border-radius: 0.75rem;
    }

    .avatar {
        width: 64px;
        height: 64px;
        border-radius: 0.875rem;
        object-fit: contain;
        padding: 0.35rem;
        background-color: oklch(0.24 0.04 var(--hue));
        border: 1px solid var(--line-divider);
        margin: 0 1rem 0 0 !important;
        flex-shrink: 0;
        transition: transform 0.25s ease;
    }

    .profile-link:hover .avatar {
        transform: scale(1.05);
    }

    .user-info {
        text-align: left;
        flex-grow: 1;
        min-width: 0;
    }

    .user-id {
        font-size: 1.25rem;
        font-weight: 700;
        color: rgba(0, 0, 0, 0.88);
        margin-bottom: 0.2rem;
        line-height: 1.3;
    }

    :root.dark .user-id {
        color: rgba(255, 255, 255, 0.92);
    }

    .user-title {
        color: rgba(0, 0, 0, 0.58);
        font-size: 0.875rem;
        line-height: 1.4;
    }

    :root.dark .user-title {
        color: rgba(255, 255, 255, 0.62);
    }

    @media (max-width: 640px) {
        .users-grid {
            grid-template-columns: 1fr;
        }
    }
</style>

<div class="users-grid">
    <div class="profile-card">
        <a href="https://www.kap0k.top/" target="_blank" rel="noopener noreferrer" class="profile-link no-styling">
            <img src="https://www.kap0k.top/kap0k.png" alt="Kap0k avatar" class="avatar" loading="lazy">
            <div class="user-info">
                <div class="user-id">Kap0k</div>
                <div class="user-title">华南理工大学网络安全研究团队</div>
            </div>
        </a>
    </div>
</div>