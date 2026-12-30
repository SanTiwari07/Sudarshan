import { beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import Settings from './Settings';

vi.mock('../context/AuthContext', () => ({ useAuth: () => ({ user: 'asha', role: 'analyst' }) }));

const sound = () => screen.getByRole('checkbox', { name: /Sound on critical verdict/ });
const evidence = () => screen.getByRole('checkbox', { name: /Open evidence automatically/ });
const save = () => fireEvent.click(screen.getByRole('button', { name: 'Save preferences' }));

describe('Settings', () => {
  beforeEach(() => localStorage.clear());

  it('still has the saved choices after a reload', () => {
    render(<Settings />);
    fireEvent.click(sound());
    fireEvent.click(evidence());
    save();
    expect(screen.getByText('Saved')).toBeInTheDocument();
    cleanup();

    render(<Settings />);
    expect(sound()).toBeChecked();
    expect(evidence()).not.toBeChecked();
  });

  it('keeps nothing that was not saved', () => {
    render(<Settings />);
    fireEvent.click(sound());
    cleanup();
    render(<Settings />);
    expect(sound()).not.toBeChecked();
  });

  it('starts from the defaults when the stored value is unreadable', () => {
    localStorage.setItem('sudarshan.preferences', '{broken');
    render(<Settings />);
    expect(sound()).not.toBeChecked();
    expect(evidence()).toBeChecked();
  });

  it('does not say Saved when the browser refuses to store', () => {
    const refuse = vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => {
      throw new Error('blocked');
    });
    render(<Settings />);
    save();
    refuse.mockRestore();
    expect(screen.queryByText('Saved')).not.toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Not saved');
  });
});
