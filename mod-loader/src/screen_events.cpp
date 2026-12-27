#include "../../sdk/include/chusan/scene.h"

#include "screen_events.h"

namespace {

void (*g_entered)(int) = nullptr;
Screen g_last = Screen::Unknown;

Screen ToScreen(chusan::scene::Scene s) {
    using chusan::scene::Scene;
    switch (s) {
        case Scene::Attract: return Screen::Attract;
        case Scene::Login: return Screen::Login;
        case Scene::MapSelect: return Screen::MapSelect;
        case Scene::TicketSelect: return Screen::TicketSelect;
        case Scene::SongSelect: return Screen::SongSelect;
        case Scene::Track: return Screen::Loading;  // the loader adds InGame and on_track_started
        case Scene::Result: return Screen::ResultScreen;
        case Scene::TotalResult:
        case Scene::UserBox:
        case Scene::CreditEnd: return Screen::EndCredit;
        default: return Screen::Unknown;  // no equivalent in Screen
    }
}

void OnScene(chusan::scene::Scene scene, int, void*) {
    const Screen screen = ToScreen(scene);
    const bool same = screen == g_last;
    g_last = screen;
    if (screen != Screen::Unknown && !same) g_entered(static_cast<int>(screen));
}

}  // namespace

bool ScreenEventsAvailable(const ModAPI* api) {
    chusan::statemachine::Layout layout;
    for (const auto& m : chusan::scene::follower.machines)
        if (!chusan::statemachine::resolve(api, m.class_name, layout)) return false;
    return true;
}

bool StartScreenEvents(const ModAPI* api, void (*entered)(int)) {
    g_entered = entered;
    return chusan::scene::follow(api, "mod_loader", &OnScene, nullptr);
}
