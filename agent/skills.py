"""بارگذاری Skillهای ایجنت از پوشه `cve-agent-skills` برای افزودن به پرامپت مدل."""
from __future__ import annotations

from functools import lru_cache

from . import config

# مسیر ریشه پوشه Skillها
SKILLS_DIR = config.PROJECT_ROOT / "cve-agent-skills"


@lru_cache(maxsize=None)
def load_skill(name: str) -> str:
    """خواندن متن یک Skill بر اساس نام پوشه آن (بدون frontmatter)."""
    skill_path = SKILLS_DIR / name / "SKILL.md"
    if not skill_path.exists():
        return ""
    text = skill_path.read_text(encoding="utf-8")
    # حذف بلوک frontmatter (--- ... ---) در ابتدای فایل
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            text = parts[2]
    return text.strip()


@lru_cache(maxsize=None)
def skills_block(names: tuple[str, ...]) -> str:
    """ترکیب متن چند Skill در یک بلوک متنی برای پرامپت سیستمی."""
    sections: list[str] = []
    for name in names:
        content = load_skill(name)
        if content:
            sections.append(f"### SKILL: {name}\n{content}")
    if not sections:
        return ""
    return "\n\n".join(sections)
