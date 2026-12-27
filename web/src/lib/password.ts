import { listText, tr } from './i18n.ts';
export const PASSWORD_HINT = tr('password.at_least_8_characters_with_a_digit');

/** 新密码不合要求时返回说明。与控制器的规则相同。 */
export function passwordProblem(p: string): string | null {
  if ([...p].length < 8) return tr('password.the_password_needs_at_least_8');
  const missing = [
    !/[0-9]/.test(p) && tr('password.a_digit'),
    !/[A-Z]/.test(p) && tr('password.an_uppercase_letter'),
    !/[^A-Za-z0-9]/.test(p) && tr('password.a_symbol'),
  ].filter((x) => !!x);
  return missing.length > 0 ? tr('password.the_password_is_missing', { list: listText(missing) }) : null;
}
